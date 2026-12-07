# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Portions contributed by flychscake under the MIT License — see LICENSE and NOTICE.
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply to N3K0CH1's work — see NOTICE.

"""Multi-chunk HTTP/HTTPS, MEGA AES-CTR, BitTorrent (aria2c), FTP/FTPS, Data-URI, and yt-dlp download engine."""

from __future__ import annotations

import base64
from collections import deque
import ctypes
import ctypes.util
import errno
import ftplib
import hashlib
import math
import ntpath
import os
import re
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tarfile
import threading
import time
import uuid
import zipfile
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable
from urllib.parse import unquote, urlparse

import httpx

from .cookies import load_cookie_jar, ydl_cookie_opts
from .database import Database
from .host_resolvers import HostCooldownDetected, is_file_host, resolve_file_host
from .link_analyzer import (
    _SilentYdlLogger,
    normalize_share_url,
)
from .mega_engine import (
    MegaPermanentError,
    MegaQuotaExceeded,
    parse_mega_time_left,
    parse_mega_url,
    parse_retry_after_header,
    resolve_mega_url,
    stream_mega_file,
)
from .models import AppSettings, DownloadItem
from .net_utils import (
    USER_AGENT,
    apply_stream_tcp_nodelay,
    infer_category,
    is_loopback_url,
    make_http_client,
    merge_cookie_header_into_jar,
    normalize_proxy_url,
    origin_referer,
    parse_content_disposition,
    probe_http,
    sanitize_filename,
)
from .platform_utils import detect_js_runtimes, find_7z, find_binary, find_bsdtar, find_unrar, has_ffmpeg
from .proxy_manager import (
    DUAL_STACK_DIRECT_IDS,
    NoHealthyProxyError,
    ProxyManager,
    RouteSpec,
    base_proxy_id,
    redact_proxy_secrets,
)
from .quotas import QuotaTracker, host_key_from_url, is_ip_scoped_quota_host
from .torrent_engine import (
    _normalize_infohash_hex,
    create_torrent_backend,
    has_torrent_engine,
    load_torrent_b64_from_resolved,
    parse_magnet_url,
    parse_torrent_bytes,
    resolve_torrent_engine_id,
    save_torrent_bytes_to_disk,
)

try:
    import yt_dlp
except ImportError:  # pragma: no cover
    yt_dlp = None  # type: ignore[assignment]

try:
    import py7zr  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover
    py7zr = None  # type: ignore[assignment]

try:
    import zstandard  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover
    zstandard = None  # type: ignore[assignment]


ARCHIVE_SUFFIXES = (
    ".zip",
    ".tar.gz",
    ".tgz",
    ".tar.xz",
    ".txz",
    ".tar.bz2",
    ".tbz2",
    ".tar.zst",
    ".tzst",
    ".tar",
    ".7z",
    ".rar",
)
CHUNK_THRESHOLD_BYTES = 1024 * 1024  # 1 MiB
QUOTA_FLUSH_BYTES = 32 * 1024 * 1024  # 32 MiB (also flushed every 5s and on pause/complete)
COALESCE_WRITE_BYTES = 256 * 1024  # 256 KiB baseline coalesced writes
HTTP_SLICE_THROTTLED = 64 * 1024  # 64 KiB responsive slices under speed limit
HTTP_SLICE_BASE = 256 * 1024  # 256 KiB initial high-throughput slice
HTTP_SLICE_MID = 512 * 1024  # 512 KiB mid-scale slice (>= 2 MiB)
HTTP_SLICE_MAX = 1024 * 1024  # 1 MiB peak slice (>= 16 MiB)
MAX_CHUNKS_PER_DOWNLOAD = 32  # 32-chunk high-BDP upper bound
DYNAMIC_SPLIT_MIN_BYTES = 4 * 1024 * 1024  # 4 MiB min remaining chunk size for end-game straggler bisection
DISK_HEADROOM_BYTES = 64 * 1024 * 1024  # 64 MiB safety margin
MAX_CHUNK_RETRIES = 3
MAX_ROUTE_FAILOVER_HOPS = 8
RECONNECT_MIN_INTERVAL_SECONDS = 60.0

_O_BINARY: int = getattr(os, "O_BINARY", 0)
_WIN_CREATE_NO_WINDOW: int = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
_WIN_CREATE_NEW_PROCESS_GROUP: int = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
_WIN_LOCK_RETRY_DELAYS: tuple[float, ...] = (0.02, 0.04, 0.08, 0.15, 0.25)
_FALLBACK_IO_LOCK = threading.Lock()


def _popen_session_kwargs() -> dict[str, Any]:
    """Return OS-appropriate Popen kwargs for isolated, windowless background child processes."""
    if os.name == "nt":
        return {"creationflags": _WIN_CREATE_NO_WINDOW | _WIN_CREATE_NEW_PROCESS_GROUP}
    return {"start_new_session": True}

_PART_RAR_RE = re.compile(r"^(?P<base>.+?)\.part(?P<num>\d+)\.rar$", re.IGNORECASE)
_SPLIT_NUM_RE = re.compile(
    r"^(?P<base>.+?\.(?:7z|zip|rar|tgz|txz|tbz2|tzst|tar(?:\.(?:gz|xz|bz2|zst))?))\.(?P<num>\d{3})$",
    re.IGNORECASE,
)
_OLD_RAR_VOL_RE = re.compile(r"^(?P<base>.+?)\.r(?P<num>\d{2})$", re.IGNORECASE)
_KNOWN_MEDIA_EXTS = (".mp4", ".mkv", ".webm", ".mp3", ".flac", ".m4a", ".opus", ".ogg", ".wav", ".ts", ".mov", ".avi", ".flv")
_TAR_FILTER_ERR: type[BaseException] = getattr(tarfile, "FilterError", ValueError)
_TAR_COMPRESSION_ERR: type[BaseException] = getattr(tarfile, "CompressionError", tarfile.ReadError)


class _InsufficientDiskSpaceError(RuntimeError):
    """Raised when the target filesystem lacks free space; must fail fast without retrying."""

    no_retry = True


def _init_linux_fallocate() -> Any:
    """Resolve Linux fallocate(2) directly (no glibc zero-fill fallback on exFAT/FUSE)."""
    if sys.platform != "linux" or sys.maxsize <= (1 << 32):
        return None
    try:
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


_LINUX_FALLOCATE = _init_linux_fallocate()


def _fast_preallocate(fd: int, total_bytes: int) -> None:
    """Reserve contiguous extents instantly via Linux fallocate(2), falling back safely to ftruncate."""
    if total_bytes <= 0:
        return
    try:
        cur_size = os.fstat(fd).st_size
    except OSError:
        cur_size = 0
    if _LINUX_FALLOCATE is not None and cur_size < total_bytes:
        rc = _LINUX_FALLOCATE(fd, 0, 0, int(total_bytes))
        if rc == 0:
            return
        err = ctypes.get_errno()
        if err == errno.ENOSPC:
            raise _InsufficientDiskSpaceError(
                f"Not enough disk space to preallocate {total_bytes / (1024 * 1024):.1f} MB"
            )
        # EOPNOTSUPP / EINVAL / ENOSYS on exFAT, FAT32, FUSE, tmpfs -> instant fallback to ftruncate
    if cur_size != total_bytes:
        try:
            os.ftruncate(fd, total_bytes)
        except OSError as exc:
            if exc.errno == errno.ENOSPC or getattr(exc, "winerror", 0) == 112:
                raise _InsufficientDiskSpaceError(
                    f"Not enough disk space to allocate {total_bytes / (1024 * 1024):.1f} MB"
                ) from exc
            raise


def _allocated_disk_bytes(path: Path) -> int:
    """Return real on-disk allocated bytes (avoiding sparse-file st_size over-reporting)."""
    try:
        st = path.stat()
    except OSError:
        return 0
    st_blocks = getattr(st, "st_blocks", 0)
    if st_blocks > 0:
        return min(int(st.st_size), int(st_blocks) * 512)
    return 0


def _scrub_cookie_header(headers: dict[str, str] | None) -> dict[str, str]:
    """Return a copy of headers with sensitive Cookie/Authorization entries removed."""
    if not headers:
        return {}
    return {
        k: v
        for k, v in headers.items()
        if k.lower() not in ("cookie", "authorization")
    }


from .platform_utils import _WinOverlapped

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


def _win32_last_error(kernel32: Any) -> int:
    get_err = getattr(kernel32, "GetLastError", None)
    if callable(get_err):
        if isinstance(get_err, _CFUNC_PTR_TYPE) and getattr(get_err, "argtypes", None) is None:
            get_err.argtypes = []
            get_err.restype = ctypes.c_uint32
        err_val = int(get_err() or 0)
        if err_val:
            return err_val
    get_ct_err = getattr(ctypes, "get_last_error", None)
    return int((get_ct_err() if callable(get_ct_err) else 0) or 0)


def _is_transient_win_lock_error(exc: OSError) -> bool:
    if isinstance(exc, PermissionError):
        return True
    winerr = getattr(exc, "winerror", None)
    if winerr in (5, 32, 33):
        return True
    return os.name == "nt" and exc.errno in (errno.EACCES, errno.EBUSY)


def _safe_replace(src: Path | str, dst: Path | str) -> None:
    """Atomically promote `src -> dst`, retrying transient Windows Defender / file-sharing locks."""
    for delay in (*_WIN_LOCK_RETRY_DELAYS, None):
        try:
            os.replace(src, dst)
            return
        except OSError as exc:
            if delay is None or not _is_transient_win_lock_error(exc):
                raise
            time.sleep(delay)


def _safe_host_path(*parts: str | os.PathLike[str]) -> Path:
    """Construct a host-compatible Path even when tests mock `os.name = 'nt'` on Python 3.13+/3.15 POSIX."""
    str_parts = [os.fspath(p) for p in parts]
    if "nt" not in sys.builtin_module_names:
        from pathlib import PosixPath

        return PosixPath(*str_parts)
    return Path(*str_parts)


def _safe_unlink(path: Path | str, *, missing_ok: bool = True) -> None:
    """Unlink `path`, retrying transient Windows Defender / file-sharing locks."""
    from pathlib import PosixPath

    target: Path = (
        path
        if isinstance(path, Path)
        else (PosixPath(path) if "nt" not in sys.builtin_module_names else Path(path))
    )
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

    def _clear_readonly(func: Callable[..., Any], failed_path: str, _exc: Any) -> None:
        try:
            os.chmod(failed_path, stat.S_IWRITE | stat.S_IREAD)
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


def _pwrite_all(
    fd: int,
    data: bytes | bytearray | memoryview,
    offset: int,
    fallback_lock: threading.Lock | None = None,
) -> int:
    """Write all bytes at `offset` cleanly across POSIX (`pwrite`) and Windows (`WriteFile` OVERLAPPED)."""
    view = memoryview(data)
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
        msvcrt_mod = None
        try:
            import msvcrt as msvcrt_mod  # type: ignore[import-not-found]
        except ImportError:
            msvcrt_mod = None
        windll_obj = getattr(ctypes, "windll", None)
        kernel32 = getattr(windll_obj, "kernel32", None) if windll_obj is not None else None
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
                if isinstance(write_file, _CFUNC_PTR_TYPE) and tuple(getattr(write_file, "argtypes", ()) or ()) != _WIN_IO_ARGTYPES:
                    write_file.argtypes = list(_WIN_IO_ARGTYPES)
                    write_file.restype = ctypes.c_int
                use_fallback = False
                while written < total:
                    cur_off = offset + written
                    step = min(total - written, 0x40000000)
                    chunk_bytes = bytes(view[written : written + step])
                    ov = _WinOverlapped()
                    ov.Offset = cur_off & 0xFFFFFFFF
                    ov.OffsetHigh = (cur_off >> 32) & 0xFFFFFFFF
                    n_written = ctypes.c_uint32(0)
                    ok = write_file(
                        handle_val,
                        chunk_bytes,
                        len(chunk_bytes),
                        ctypes.pointer(n_written),
                        ctypes.pointer(ov),
                    )
                    if not ok:
                        win_err = _win32_last_error(kernel32)
                        if win_err == 997:  # ERROR_IO_PENDING
                            get_ov = getattr(kernel32, "GetOverlappedResult", None)
                            if callable(get_ov):
                                if isinstance(get_ov, _CFUNC_PTR_TYPE) and tuple(getattr(get_ov, "argtypes", ()) or ()) != _WIN_GET_OV_ARGTYPES:
                                    get_ov.argtypes = list(_WIN_GET_OV_ARGTYPES)
                                    get_ov.restype = ctypes.c_int
                                ok = get_ov(handle_val, ctypes.pointer(ov), ctypes.pointer(n_written), 1)
                                if not ok:
                                    win_err = _win32_last_error(kernel32)
                        if not ok:
                            if written == 0 and win_err == 6:  # ERROR_INVALID_HANDLE -> mocked/non-OS fd fallback
                                use_fallback = True
                                break
                            if win_err == 112:  # ERROR_DISK_FULL
                                raise OSError(errno.ENOSPC, "No space left on device")
                            raise OSError(win_err or errno.EIO, f"Win32 WriteFile failed at offset {cur_off} (WinError {win_err})")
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
        windll_obj = getattr(ctypes, "windll", None)
        kernel32 = getattr(windll_obj, "kernel32", None) if windll_obj is not None else None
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
                if isinstance(read_file, _CFUNC_PTR_TYPE) and tuple(getattr(read_file, "argtypes", ()) or ()) != _WIN_IO_ARGTYPES:
                    read_file.argtypes = list(_WIN_IO_ARGTYPES)
                    read_file.restype = ctypes.c_int
                use_fallback = False
                out = bytearray()
                while len(out) < size:
                    cur_off = offset + len(out)
                    step = min(size - len(out), 0x40000000)
                    raw_buf = ctypes.create_string_buffer(step)
                    ov = _WinOverlapped()
                    ov.Offset = cur_off & 0xFFFFFFFF
                    ov.OffsetHigh = (cur_off >> 32) & 0xFFFFFFFF
                    n_read = ctypes.c_uint32(0)
                    ok = read_file(handle_val, raw_buf, step, ctypes.pointer(n_read), ctypes.pointer(ov))
                    if not ok:
                        win_err = _win32_last_error(kernel32)
                        if win_err == 997:  # ERROR_IO_PENDING
                            get_ov = getattr(kernel32, "GetOverlappedResult", None)
                            if callable(get_ov):
                                if isinstance(get_ov, _CFUNC_PTR_TYPE) and tuple(getattr(get_ov, "argtypes", ()) or ()) != _WIN_GET_OV_ARGTYPES:
                                    get_ov.argtypes = list(_WIN_GET_OV_ARGTYPES)
                                    get_ov.restype = ctypes.c_int
                                ok = get_ov(handle_val, ctypes.pointer(ov), ctypes.pointer(n_read), 1)
                                if not ok:
                                    win_err = _win32_last_error(kernel32)
                        if not ok:
                            if win_err == 38:  # ERROR_HANDLE_EOF
                                break
                            if len(out) == 0 and win_err == 6:  # ERROR_INVALID_HANDLE -> mocked/non-OS fd fallback
                                use_fallback = True
                                break
                            raise OSError(
                                win_err or errno.EIO,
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


def _try_bisect_straggler(
    chunks: list[dict[str, int]],
    *,
    min_split_bytes: int = DYNAMIC_SPLIT_MIN_BYTES,
    max_total_chunks: int = 128,
    in_flight_end: dict[int, int] | None = None,
) -> int | None:
    """Bisect the largest remaining active chunk in-place (caller holds chunk/state lock).

    Returns the newly appended chunk index so an idle worker can steal the upper half
    using its already-open keep-alive client without opening any extra concurrency.
    Respects `in_flight_end` so an active out-of-lock pwrite can never overshoot `victim['end']`.
    """
    if len(chunks) >= max_total_chunks:
        return None
    best_idx = -1
    best_rem = 0
    for idx, ch in enumerate(chunks):
        eff_cur = max(ch["current"], (in_flight_end.get(idx, 0) if in_flight_end else 0))
        rem = (ch["end"] - eff_cur) + 1
        if rem > best_rem:
            best_rem = rem
            best_idx = idx
    if best_idx < 0 or best_rem < min_split_bytes or best_rem < 2:
        return None
    victim = chunks[best_idx]
    cur = max(victim["current"], (in_flight_end.get(best_idx, 0) if in_flight_end else 0))
    old_end = victim["end"]
    mid = cur + ((old_end - cur + 1) // 2)
    if mid <= cur or mid > old_end:
        return None
    victim["end"] = mid - 1
    new_id = len(chunks)
    chunks.append({"id": new_id, "start": mid, "end": old_end, "current": mid})
    return new_id


class SpeedMeter:
    """O(1) bucketed sliding-window + time-aware EWMA transfer speed meter."""

    _BUCKET_S = 0.05  # 50ms aggregation buckets keep deque <= ~45 entries even at 10 Gbps
    _EWMA_TAU = 0.6

    def __init__(self, window_s: float = 2.0, alpha: float = 0.35) -> None:
        self._window_s = max(0.5, float(window_s))
        self._alpha = alpha
        self._samples: deque[list[float]] = deque()  # [bucket_ts, bytes]
        self._window_bytes: int = 0
        self._start_ts: float | None = None
        self._last_sample_ts: float | None = None
        self._ewma: float = 0.0

    def record(self, num_bytes: int, now: float | None = None) -> None:
        """O(1) hot-path byte recording without computing EWMA on every packet."""
        if num_bytes <= 0:
            return
        ts = time.monotonic() if now is None else now
        if self._start_ts is None:
            self._start_ts = ts
        b = int(num_bytes)
        if self._samples and (ts - self._samples[-1][0]) < self._BUCKET_S:
            self._samples[-1][1] += b
        else:
            self._samples.append([ts, float(b)])
        self._window_bytes += b

    def add(self, num_bytes: int, now: float | None = None) -> float:
        ts = time.monotonic() if now is None else now
        if num_bytes > 0:
            self.record(num_bytes, ts)
        return self.sample(ts)

    def sample(self, now: float | None = None) -> float:
        ts = time.monotonic() if now is None else now
        cutoff = ts - self._window_s
        while self._samples and self._samples[0][0] < cutoff:
            _, b = self._samples.popleft()
            self._window_bytes -= int(b)
        if self._window_bytes < 0:
            self._window_bytes = 0
        if self._start_ts is None:
            self._ewma = 0.0
            self._last_sample_ts = ts
            return 0.0
        denom = min(self._window_s, max(0.25, ts - self._start_ts))
        instant = self._window_bytes / denom
        if self._ewma <= 0.0 or instant <= 0.0:
            self._ewma = instant
        else:
            dt = max(0.01, ts - self._last_sample_ts) if self._last_sample_ts is not None else 0.2
            eff_alpha = 1.0 - math.exp(-dt / self._EWMA_TAU)
            self._ewma = (eff_alpha * instant) + ((1.0 - eff_alpha) * self._ewma)
        self._last_sample_ts = ts
        return self._ewma


def _ensure_disk_space(target_dir: Path, needed_bytes: int, already_allocated: int = 0) -> None:
    """Verify sufficient free disk space before starting a large transfer or extraction."""
    extra_needed = max(0, int(needed_bytes) - max(0, int(already_allocated)))
    if extra_needed <= 0:
        return
    try:
        probe_dir = target_dir if target_dir.exists() else target_dir.parent
        while not probe_dir.exists() and probe_dir != probe_dir.parent:
            probe_dir = probe_dir.parent
        free_bytes = shutil.disk_usage(probe_dir).free
    except OSError:
        return
    if free_bytes < extra_needed + DISK_HEADROOM_BYTES:
        need_mb = extra_needed / (1024 * 1024)
        free_mb = free_bytes / (1024 * 1024)
        raise _InsufficientDiskSpaceError(
            f"Not enough disk space in {target_dir} (need ~{need_mb:.1f} MB, only {free_mb:.1f} MB free)"
        )


def _split_archive_info(name: str) -> tuple[str, int] | None:
    """Return (base_key, volume_number) for multi-part archives, or None if single-file."""
    m = _PART_RAR_RE.match(name)
    if m:
        return m.group("base").lower(), int(m.group("num"))
    m = _SPLIT_NUM_RE.match(name)
    if m:
        return m.group("base").lower(), int(m.group("num"))
    m = _OLD_RAR_VOL_RE.match(name)
    if m:
        return m.group("base").lower(), int(m.group("num")) + 2
    return None


def _is_extractable_archive_name(name: str) -> bool:
    low = name.lower()
    if low.endswith(ARCHIVE_SUFFIXES):
        return True
    return bool(_SPLIT_NUM_RE.match(name) or _OLD_RAR_VOL_RE.match(name))


def _sanitize_torrent_root_name(name: str) -> str:
    """Preserve valid Linux characters (like ':' and '%20') on POSIX while sanitizing NTFS names on Windows."""
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", "", str(name or "")).strip()
    cleaned = cleaned.split("/")[-1].split("\\")[-1].strip()
    if cleaned in ("", ".", ".."):
        return ""
    if os.name == "nt":
        return sanitize_filename(cleaned, "", unquote_name=False)
    return cleaned

HOST_CAP_TTL_SECONDS = 900.0  # 15 min TTL for runtime per-host concurrency caps

# Minimal guard list ONLY for ultra-strict single-use free-tier hosts that can kill an active
# browser stream on a 2nd concurrent socket (or require explicit Accept-Ranges: bytes before probing).
# All other hosts probe multi-chunk dynamically via Stream-First mid-stream splitting — no static blacklist.
SINGLE_CONNECTION_HOSTS: frozenset[str] = frozenset({
    "rapidgator",
    "rg.to",
    "nitroflare",
})

DEBRID_CDN_HINTS: tuple[str, ...] = (
    "real-debrid",
    "rdeb.io",
    "alldebrid",
    "debrid.it",
    "torbox",
    "tb-cdn",
    "debrid-link",
    "debrid.link",
    "premiumize",
    "energycdn",
)


def _host_matches_token(dom: str, token: str) -> bool:
    """Match a host token on exact domain/subdomain or full DNS label boundaries."""
    d = (dom or "").lower().strip(".")
    t = (token or "").lower().strip(".")
    if not d or not t:
        return False
    if "." in t:
        return d == t or d.endswith(f".{t}")
    labels = d.split(".")
    return any(lbl == t or lbl.startswith(f"{t}-") or lbl.endswith(f"-{t}") for lbl in labels)


class _DownloadPaused(Exception):
    """Internal control-flow signal when a user pauses an active download."""


class _DownloadCancelled(Exception):
    """Internal control-flow signal when a user removes an active download."""


class _QuotaCooldownError(Exception):
    """Signals that a file host reported a quota/rate-limit cooldown."""

    def __init__(self, wait_seconds: int, host_key: str, message: str, exact: bool = True) -> None:
        super().__init__(message)
        self.wait_seconds = max(5, int(wait_seconds))
        self.host_key = host_key
        self.exact = exact


class _HtmlResponseError(RuntimeError):
    """Signals that a filehost transfer unexpectedly returned an HTML webpage instead of the file."""


class _PermanentHttpError(RuntimeError):
    """Signals a permanent HTTP client error (e.g. 404/410/403) that should fail immediately without retrying."""


class _DownshiftToSingleStream(Exception):
    """Signals that multi-chunk download hit strict server concurrency limits and should retry as 1 connection."""


class _ArchivePasswordError(RuntimeError):
    """Signals that an archive requires a password that was missing or did not match."""


def _read_rar5_vint(buf: bytes, offset: int) -> tuple[int, int] | None:
    """Decode a RAR5 variable-length unsigned integer at `offset`."""
    val = 0
    shift = 0
    pos = offset
    limit = min(len(buf), offset + 10)
    while pos < limit:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
    return None


def _has_7z_aes_coder(header_bytes: bytes) -> bool:
    """Return True if a 7z Header/EncodedHeader contains the 7zAES coder ID (06 F1 07 01)."""
    aes_id = b"\x06\xf1\x07\x01"
    idx = 0
    while True:
        pos = header_bytes.find(aes_id, idx)
        if pos < 0:
            return False
        if pos > 0 and (header_bytes[pos - 1] & 0x0F) == 4:
            return True
        idx = pos + 1


def detect_archive_encryption(
    head_bytes: bytes,
    tail_bytes: bytes = b"",
    total_bytes: int = 0,
) -> bool | None:
    """Inspect archive header/tail bytes for password protection without full download.

    Returns:
      - True if encryption is detected (ZIP, RAR4, RAR5, or 7z),
      - False if the archive header was parsed and is unencrypted,
      - None if the format is unrecognized or more bytes are needed.
    """
    if not head_bytes or len(head_bytes) < 8:
        return None

    # 1. ZIP (walk all Local File Headers in head_bytes + optional Central Directory in tail_bytes)
    if head_bytes.startswith(b"PK\x03\x04"):
        lfh_pos = 0
        seen_non_dir_lfh = False
        while lfh_pos >= 0 and lfh_pos + 30 <= len(head_bytes):
            flags = struct.unpack_from("<H", head_bytes, lfh_pos + 6)[0]
            if flags & 0x0001:
                return True
            comp_sz = struct.unpack_from("<I", head_bytes, lfh_pos + 18)[0]
            fn_len = struct.unpack_from("<H", head_bytes, lfh_pos + 26)[0]
            ex_len = struct.unpack_from("<H", head_bytes, lfh_pos + 28)[0]
            fn_end = lfh_pos + 30 + fn_len
            is_dir_entry = (
                fn_len > 0
                and fn_end <= len(head_bytes)
                and head_bytes[fn_end - 1 : fn_end] in (b"/", b"\\")
            )
            if not is_dir_entry:
                seen_non_dir_lfh = True
            next_lfh = fn_end + ex_len + comp_sz
            if next_lfh > lfh_pos and next_lfh + 30 <= len(head_bytes) and head_bytes[next_lfh : next_lfh + 4] == b"PK\x03\x04":
                lfh_pos = next_lfh
            elif (flags & 0x0008) and comp_sz == 0:
                # Streaming ZIP with data descriptor: scan forward past filename+extra only when
                # compressed size is deferred, validating plausible LFH fields to avoid payload false positives.
                search_pos = min(len(head_bytes), fn_end + ex_len)
                found_next = -1
                while search_pos >= 0 and search_pos + 30 <= len(head_bytes):
                    cand_pos = head_bytes.find(b"PK\x03\x04", search_pos)
                    if cand_pos < 0 or cand_pos + 30 > len(head_bytes):
                        break
                    ver_needed, _cf, c_method = struct.unpack_from("<HHH", head_bytes, cand_pos + 4)
                    c_fn_len = struct.unpack_from("<H", head_bytes, cand_pos + 26)[0]
                    if (
                        (ver_needed & 0xFF) <= 63
                        and c_method in (0, 8, 9, 12, 14, 93, 99)
                        and c_fn_len > 0
                        and cand_pos + 30 + c_fn_len <= len(head_bytes)
                    ):
                        found_next = cand_pos
                        break
                    search_pos = cand_pos + 4
                lfh_pos = found_next
            else:
                break
        scan_buf = tail_bytes if tail_bytes else head_bytes
        cd_pos = 0
        saw_cd = False
        while True:
            idx = scan_buf.find(b"PK\x01\x02", cd_pos)
            if idx < 0 or idx + 46 > len(scan_buf):
                break
            saw_cd = True
            cd_flags = struct.unpack_from("<H", scan_buf, idx + 8)[0]
            if cd_flags & 0x0001:
                return True
            cd_pos = idx + 46
        if tail_bytes:
            # Verify whether the entire Central Directory fit inside tail_bytes (check EOCD)
            eocd_idx = tail_bytes.rfind(b"PK\x05\x06")
            if eocd_idx >= 0 and eocd_idx + 22 <= len(tail_bytes):
                cd_size, cd_offset = struct.unpack_from("<II", tail_bytes, eocd_idx + 12)
                if total_bytes > 0 and cd_offset != 0xFFFFFFFF and cd_offset < (total_bytes - len(tail_bytes)):
                    # Central Directory begins before tail_bytes window; cannot assert False
                    return None
                if cd_size > len(tail_bytes):
                    return None
            if saw_cd or eocd_idx >= 0:
                return False
            return False if (len(head_bytes) >= 30 and seen_non_dir_lfh) else None
        return False if (len(head_bytes) >= 30 and seen_non_dir_lfh) else None

    # 2. RAR5 (magic Rar!\x1a\x07\x01\x00)
    if head_bytes.startswith(b"Rar!\x1a\x07\x01\x00"):
        pos = 8
        saw_plain_file = False
        while pos + 7 <= len(head_bytes):
            p = pos + 4  # skip 4-byte HEAD_CRC
            res = _read_rar5_vint(head_bytes, p)
            if res is None:
                return None
            head_size, p = res
            block_start = p
            block_end = block_start + head_size
            res = _read_rar5_vint(head_bytes, p)
            if res is None:
                return None
            head_type, p = res
            res = _read_rar5_vint(head_bytes, p)
            if res is None:
                return None
            head_flags, p = res
            if head_type == 4:
                # RAR5 Archive Encryption Header (header-encrypted)
                return True
            extra_size = 0
            data_size = 0
            if head_flags & 0x0001:
                res = _read_rar5_vint(head_bytes, p)
                if res is None:
                    return None
                extra_size, p = res
            if head_flags & 0x0002:
                res = _read_rar5_vint(head_bytes, p)
                if res is None:
                    return None
                data_size, p = res
            if head_type == 2:
                # File Header — check extra area for File Encryption record (type 0x01)
                if block_end > len(head_bytes):
                    return None
                f_flags_res = _read_rar5_vint(head_bytes, p)
                is_dir_entry = bool(f_flags_res and (f_flags_res[0] & 0x01))
                if extra_size > 0 and extra_size <= head_size:
                    ep = block_end - extra_size
                    while ep < block_end:
                        r_sz = _read_rar5_vint(head_bytes, ep)
                        if r_sz is None:
                            break
                        rec_size, ep = r_sz
                        rec_body_start = ep
                        r_tp = _read_rar5_vint(head_bytes, ep)
                        if r_tp is None:
                            break
                        rec_type, _ = r_tp
                        if rec_type == 0x01:
                            return True
                        if rec_size <= 0:
                            break
                        ep = rec_body_start + rec_size
                if not is_dir_entry:
                    saw_plain_file = True
            next_pos = block_end + data_size
            if next_pos <= pos:
                break
            pos = next_pos
        return False if saw_plain_file else None

    # 3. RAR4 (magic Rar!\x1a\x07\x00)
    if head_bytes.startswith(b"Rar!\x1a\x07\x00"):
        pos = 7
        saw_plain_file = False
        while pos + 7 <= len(head_bytes):
            _crc, head_type, head_flags, head_size = struct.unpack_from("<HBHH", head_bytes, pos)
            if head_size < 7:
                break
            if head_type == 0x73:
                if head_flags & 0x0080:  # MHD_PASSWORD (header-encrypted)
                    return True
                pos += head_size
            elif head_type == 0x74:
                if head_flags & 0x0004:  # LHD_PASSWORD (file-encrypted)
                    return True
                is_dir_entry = (head_flags & 0x00E0) == 0x00E0
                if not is_dir_entry:
                    saw_plain_file = True
                pack_size = struct.unpack_from("<I", head_bytes, pos + 7)[0] if pos + 11 <= len(head_bytes) else 0
                next_pos = pos + head_size + pack_size
                if next_pos <= pos:
                    break
                pos = next_pos
            else:
                add_size = 0
                if (head_flags & 0x8000) and pos + 11 <= len(head_bytes):
                    add_size = struct.unpack_from("<I", head_bytes, pos + 7)[0]
                pos += head_size + add_size
        return False if saw_plain_file else None

    # 4. 7z (magic 7z\xbc\xaf\x27\x1c — metadata header at end of file)
    if head_bytes.startswith(b"7z\xbc\xaf\x27\x1c"):
        if len(head_bytes) < 32:
            return None
        next_offset, next_size = struct.unpack_from("<QQ", head_bytes, 12)
        if next_size == 0 or next_size > 16 * 1024 * 1024:
            return None
        hdr_start = 32 + next_offset
        hdr_end = hdr_start + next_size
        nh = b""
        if hdr_end <= len(head_bytes):
            nh = head_bytes[hdr_start:hdr_end]
        elif tail_bytes and total_bytes >= hdr_end:
            tail_start = total_bytes - len(tail_bytes)
            if hdr_start >= tail_start:
                nh = tail_bytes[hdr_start - tail_start : hdr_end - tail_start]
        if not nh:
            return None
        if nh[0:1] in (b"\x01", b"\x17"):
            return _has_7z_aes_coder(nh)
        return None

    return None


def detect_archive_file_encryption(archive_path: Path) -> bool | None:
    """Inspect an archive file on disk for password protection."""
    try:
        size = archive_path.stat().st_size
        if size < 8:
            return None
        with open(archive_path, "rb") as fp:
            head = fp.read(min(8192, size))
            if head.startswith(b"PK\x03\x04"):
                try:
                    with zipfile.ZipFile(archive_path, "r") as zf:
                        infos = zf.infolist()
                        if infos:
                            return any(bool(zi.flag_bits & 0x0001) for zi in infos)
                except Exception:
                    pass
            if head.startswith(b"7z\xbc\xaf\x27\x1c") and len(head) >= 32:
                next_offset, next_size = struct.unpack_from("<QQ", head, 12)
                hdr_start = 32 + next_offset
                if 0 < next_size <= 16 * 1024 * 1024 and hdr_start + next_size <= size:
                    fp.seek(hdr_start)
                    nh = fp.read(next_size)
                    if nh and nh[0:1] in (b"\x01", b"\x17"):
                        return _has_7z_aes_coder(nh)
                    return None
            tail = b""
            if size > 8192:
                tail_len = min(65536, size)
                fp.seek(size - tail_len)
                tail = fp.read(tail_len)
            else:
                tail = head
        return detect_archive_encryption(head, tail_bytes=tail, total_bytes=size)
    except OSError:
        return None


class TokenBucketLimiter:
    """Thread-safe shared bandwidth limiter across all active workers."""

    def __init__(self, kbps: int = 0) -> None:
        self._lock = threading.Lock()
        self._rate_bps = max(0, kbps) * 1024
        self._tokens = float(self._rate_bps)
        self._last = time.monotonic()

    def set_limit_kbps(self, kbps: int) -> None:
        with self._lock:
            self._rate_bps = max(0, int(kbps)) * 1024
            self._tokens = float(self._rate_bps)
            self._last = time.monotonic()

    def effective_flush_bytes(self, transferred_bytes: int = 0) -> int:
        """Adaptive write coalescing threshold: 256 KiB -> 512 KiB -> 1 MiB unlimited; responsive when throttled."""
        rate = self._rate_bps
        if rate <= 0:
            if transferred_bytes >= 16 * 1024 * 1024:
                return HTTP_SLICE_MAX
            if transferred_bytes >= 2 * 1024 * 1024:
                return HTTP_SLICE_MID
            return HTTP_SLICE_BASE
        return max(16384, min(HTTP_SLICE_THROTTLED, rate // 4))

    def consume(self, num_bytes: int, stop_check: Callable[[], bool]) -> None:
        if num_bytes <= 0 or self._rate_bps <= 0:
            return
        remaining = float(num_bytes)
        while remaining > 0.0:
            with self._lock:
                if self._rate_bps <= 0:
                    return
                now = time.monotonic()
                elapsed = max(0.0, now - self._last)
                self._last = now
                self._tokens = min(float(self._rate_bps), self._tokens + elapsed * self._rate_bps)
                if self._tokens >= remaining:
                    self._tokens -= remaining
                    return
                if self._tokens >= 1.0:
                    remaining -= self._tokens
                    self._tokens = 0.0
                target_chunk = min(remaining, float(self._rate_bps))
                needed = target_chunk / self._rate_bps
            if stop_check():
                return
            time.sleep(min(0.15, max(0.01, needed)))


def _unique_target_path(
    save_dir: Path,
    filename: str,
    reserved: set[str] | None = None,
) -> Path:
    """Return a non-colliding file path in save_dir."""
    save_dir.mkdir(parents=True, exist_ok=True)
    safe_name = sanitize_filename(filename, "download", unquote_name=False)
    res_low = reserved or set()

    def _is_free(path: Path) -> bool:
        return (
            path.name.lower() not in res_low
            and not path.exists()
            and not Path(f"{path}.aetherpart").exists()
        )

    candidate = save_dir / safe_name
    if _is_free(candidate):
        return candidate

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

    counter = 1
    while True:
        alt = save_dir / f"{stem} ({counter}){suffix}"
        if _is_free(alt):
            return alt
        counter += 1


def _archive_stem(path: Path) -> str:
    name = path.name
    m_rar = _PART_RAR_RE.match(name)
    if m_rar:
        raw_stem = m_rar.group("base")
    else:
        m_num = _SPLIT_NUM_RE.match(name)
        if m_num:
            inner = m_num.group("base")
            lower_in = inner.lower()
            for multi_ext in (".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst"):
                if lower_in.endswith(multi_ext):
                    raw_stem = inner[: -len(multi_ext)]
                    break
            else:
                raw_stem = os.path.splitext(inner)[0]
        else:
            lower = name.lower()
            for multi_ext in (".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst"):
                if lower.endswith(multi_ext):
                    raw_stem = name[: -len(multi_ext)]
                    break
            else:
                raw_stem = path.stem
    return sanitize_filename(raw_stem, "extracted", unquote_name=False)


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
    from pathlib import PosixPath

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


def _has_unsafe_member_colon(member_name: str) -> bool:
    """Reject drive-prefixed (`C:foo`) or NTFS Alternate Data Stream (`file.txt:stream`) archive member paths."""
    return any(":" in seg for seg in re.split(r"[\\/]+", member_name) if seg)


_WIN_MEMBER_RESERVED_RE = re.compile(
    r"^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9\u00b9\u00b2\u00b3]|LPT[1-9\u00b9\u00b2\u00b3])$",
    re.IGNORECASE,
)


def _win_long_fs_path(path_obj: Path, *, force: bool = False) -> str | Path:
    """Enable `\\\\?\\` extended-length Win32 filesystem access when extracted paths approach MAX_PATH."""
    if os.name != "nt" or "nt" not in sys.builtin_module_names:
        return path_obj
    raw = ntpath.abspath(os.fspath(path_obj))
    if (not force and len(raw) < 235) or raw.startswith("\\\\?\\"):
        return path_obj
    if raw.startswith("\\\\"):
        return "\\\\?\\UNC\\" + raw[2:]
    return "\\\\?\\" + raw


def _sanitize_archive_member_for_windows(member_name: str) -> tuple[str, bool]:
    """Sanitize Windows-hostile characters/trailing dots/reserved device names in validated relative member paths."""
    if _has_unsafe_member_colon(member_name):
        raise ValueError(f"Unsafe archive path: {member_name}")
    raw = member_name.replace("\\", "/")
    if raw.startswith("/"):
        raise ValueError(f"Unsafe archive path: {member_name}")
    is_dir = raw.endswith("/")
    segs = [s for s in raw.split("/") if s and s != "."]
    if not segs:
        return "", is_dir
    out_segs: list[str] = []
    changed = "\\" in member_name
    for seg in segs:
        if seg == "..":
            raise ValueError(f"Unsafe archive path: {member_name}")
        cleaned = re.sub(r'[<>"|?*\x00-\x1f]+', "_", seg).rstrip(" .")
        if not cleaned:
            cleaned = "_"
        stem0 = cleaned.split(".", 1)[0].rstrip(" ")
        if stem0 and _WIN_MEMBER_RESERVED_RE.fullmatch(stem0):
            cleaned = f"_{cleaned}"
        if cleaned != seg:
            changed = True
        out_segs.append(cleaned)
    return "/".join(out_segs), changed


def _open_with_win_lock_retry(opener: Callable[[], Any]) -> Any:
    """Retry opening a newly-promoted archive file if Windows Defender/SmartScreen holds a brief sharing lock."""
    for delay in (*_WIN_LOCK_RETRY_DELAYS, None):
        try:
            return opener()
        except OSError as exc:
            if delay is None or not _is_transient_win_lock_error(exc):
                raise
            time.sleep(delay)


def _safe_extract_zip(
    archive_path: Path,
    dest_dir: Path,
    password: str = "",
    cancel_check: Callable[[], bool] | None = None,
) -> None:
    dest_resolved = dest_dir.resolve()
    pwd_bytes = password.encode("utf-8") if password else None
    is_win_mode = os.name == "nt" or sys.platform == "win32"
    real_nt_fs = os.name == "nt" and "nt" in sys.builtin_module_names
    with _open_with_win_lock_retry(lambda: zipfile.ZipFile(archive_path, "r")) as zf:
        infos = zf.infolist()
        total_uncompressed = 0
        member_targets: list[tuple[zipfile.ZipInfo, Path, bool]] = []
        for member in infos:
            if is_win_mode and _has_unsafe_member_colon(member.filename):
                raise ValueError(f"Unsafe zip path: {member.filename}")
            norm_raw = member.filename.replace("\\", "/")
            raw_parts = [p for p in norm_raw.split("/") if p]
            if norm_raw.startswith("/") or any(p == ".." for p in raw_parts):
                raise ValueError(f"Unsafe zip path: {member.filename}")
            rel_path = member.filename
            needs_manual_write = False
            if is_win_mode:
                san_rel, was_changed = _sanitize_archive_member_for_windows(member.filename)
                if san_rel:
                    rel_path = san_rel
                    needs_manual_write = was_changed
            target = (dest_dir / rel_path).resolve()
            if not target.is_relative_to(dest_resolved):
                raise ValueError(f"Unsafe zip path: {member.filename}")
            if real_nt_fs and len(os.fspath(target)) >= 235:
                needs_manual_write = True
            total_uncompressed += max(0, int(member.file_size))
            member_targets.append((member, target, needs_manual_write))
        _ensure_disk_space(dest_dir, total_uncompressed)
        for member, target, manual_write in member_targets:
            if cancel_check is not None and cancel_check():
                raise _DownloadCancelled()
            if not manual_write:
                zf.extract(member, dest_dir, pwd=pwd_bytes)
                continue
            if member.is_dir():
                os.makedirs(_win_long_fs_path(target), exist_ok=True)
                continue
            os.makedirs(_win_long_fs_path(target.parent), exist_ok=True)
            with zf.open(member, "r", pwd=pwd_bytes) as src_fp, open(_win_long_fs_path(target), "wb") as dst_fp:
                shutil.copyfileobj(src_fp, dst_fp, length=256 * 1024)


def _sanitize_tar_symlink_target_for_windows(linkname: str) -> tuple[str, bool]:
    """Sanitize non-parent segments of a relative symlink target on Windows while preserving `..` traversal checks."""
    if _has_unsafe_member_colon(linkname):
        raise ValueError(f"Unsafe tar link target: {linkname}")
    raw = linkname.replace("\\", "/")
    if raw.startswith("/"):
        raise ValueError(f"Unsafe tar link target: {linkname}")
    changed = "\\" in linkname
    out_segs: list[str] = []
    for seg in raw.split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            out_segs.append("..")
            continue
        cleaned = re.sub(r'[<>"|?*\x00-\x1f]+', "_", seg).rstrip(" .")
        if not cleaned:
            cleaned = "_"
        stem0 = cleaned.split(".", 1)[0].rstrip(" ")
        if stem0 and _WIN_MEMBER_RESERVED_RE.fullmatch(stem0):
            cleaned = f"_{cleaned}"
        if cleaned != seg:
            changed = True
        out_segs.append(cleaned)
    return "/".join(out_segs), changed


def _validate_and_unpack_tar_handle(
    tf: tarfile.TarFile,
    dest_dir: Path,
    dest_resolved: Path,
    *,
    streaming: bool = False,
    cancel_check: Callable[[], bool] | None = None,
) -> None:
    is_win_mode = os.name == "nt" or sys.platform == "win32"
    real_nt_fs = os.name == "nt" and "nt" in sys.builtin_module_names
    use_filter = hasattr(tarfile, "data_filter")

    def _validate_tar_member(member: tarfile.TarInfo) -> Path:
        if is_win_mode and _has_unsafe_member_colon(member.name):
            raise ValueError(f"Unsafe tar path: {member.name}")
        norm_raw = member.name.replace("\\", "/")
        if norm_raw.startswith("/") or any(p == ".." for p in norm_raw.split("/") if p):
            raise ValueError(f"Unsafe tar path: {member.name}")
        eff_name = member.name
        if is_win_mode:
            san_rel, changed = _sanitize_archive_member_for_windows(member.name)
            if san_rel:
                eff_name = san_rel
                if changed:
                    member.name = san_rel + ("/" if (member.isdir() and norm_raw.endswith("/")) else "")
            elif all(not s or s == "." for s in norm_raw.split("/")):
                eff_name = "."
        target = (dest_dir / eff_name).resolve()
        if not target.is_relative_to(dest_resolved):
            raise ValueError(f"Unsafe tar path: {member.name}")
        if member.isdev() or member.isfifo():
            raise ValueError(f"Unsafe tar special file: {member.name}")
        if member.issym() or member.islnk():
            if is_win_mode and _has_unsafe_member_colon(member.linkname):
                raise ValueError(f"Unsafe tar link target: {member.name} -> {member.linkname}")
            ln_raw = member.linkname.replace("\\", "/")
            if ln_raw.startswith("/"):
                raise ValueError(f"Unsafe tar link target: {member.name} -> {member.linkname}")
            eff_ln = member.linkname
            if member.islnk():
                if any(p == ".." for p in ln_raw.split("/") if p):
                    raise ValueError(f"Unsafe tar link target: {member.name} -> {member.linkname}")
                if is_win_mode:
                    san_ln, ln_changed = _sanitize_archive_member_for_windows(member.linkname)
                    if san_ln:
                        eff_ln = san_ln
                        if ln_changed:
                            member.linkname = san_ln
                link_base = dest_dir
            else:
                if is_win_mode:
                    san_ln, ln_changed = _sanitize_tar_symlink_target_for_windows(member.linkname)
                    if san_ln:
                        eff_ln = san_ln
                        if ln_changed:
                            member.linkname = san_ln
                link_base = target.parent
            link_target = (link_base / eff_ln).resolve()
            if not link_target.is_relative_to(dest_resolved):
                raise ValueError(f"Unsafe tar link target: {member.name} -> {member.linkname}")
        return target

    if streaming:
        for member in tf:
            if cancel_check is not None and cancel_check():
                raise _DownloadCancelled()
            target = _validate_tar_member(member)
            _ensure_disk_space(dest_dir, max(0, int(member.size)))
            extract_dest: Path | str = (
                _win_long_fs_path(dest_dir, force=True) if (real_nt_fs and len(os.fspath(target)) >= 235) else dest_dir
            )
            if use_filter:
                tf.extract(member, extract_dest, filter="data")
            else:
                tf.extract(member, extract_dest)
        return

    members = tf.getmembers()
    total_uncompressed = 0
    for member in members:
        _validate_tar_member(member)
        total_uncompressed += max(0, int(member.size))
    _ensure_disk_space(dest_dir, total_uncompressed)
    for member in members:
        if cancel_check is not None and cancel_check():
            raise _DownloadCancelled()
        # Re-validate immediately before extraction in case an earlier member materialized a directory symlink
        target = _validate_tar_member(member)
        extract_dest = (
            _win_long_fs_path(dest_dir, force=True) if (real_nt_fs and len(os.fspath(target)) >= 235) else dest_dir
        )
        if use_filter:
            tf.extract(member, extract_dest, filter="data")
        else:
            tf.extract(member, extract_dest)


def _safe_extract_tar(
    archive_path: Path,
    dest_dir: Path,
    cancel_check: Callable[[], bool] | None = None,
) -> None:
    dest_resolved = dest_dir.resolve()
    low_name = archive_path.name.lower()
    is_zst = low_name.endswith((".tar.zst", ".tzst"))
    try:
        with _open_with_win_lock_retry(lambda: tarfile.open(archive_path, "r:*")) as tf:
            _validate_and_unpack_tar_handle(
                tf,
                dest_dir,
                dest_resolved,
                streaming=False,
                cancel_check=cancel_check,
            )
            return
    except tarfile.ReadError:
        if not is_zst or zstandard is None:
            raise

    with _open_with_win_lock_retry(lambda: open(archive_path, "rb")) as raw_fp:
        dctx = zstandard.ZstdDecompressor()
        with dctx.stream_reader(raw_fp) as zst_stream:
            with tarfile.open(fileobj=zst_stream, mode="r|") as tf_stream:
                _validate_and_unpack_tar_handle(
                    tf_stream,
                    dest_dir,
                    dest_resolved,
                    streaming=True,
                    cancel_check=cancel_check,
                )


def _safe_extract_py7zr(
    archive_path: Path,
    dest_dir: Path,
    password: str = "",
    cancel_check: Callable[[], bool] | None = None,
) -> None:
    """Pure-Python `.7z` (including 7zAES password-protected) extractor fallback via `py7zr`."""
    if py7zr is None:
        raise RuntimeError("py7zr not installed")
    dest_resolved = dest_dir.resolve()
    is_win_mode = os.name == "nt" or sys.platform == "win32"
    real_nt_fs = os.name == "nt" and "nt" in sys.builtin_module_names
    pw_arg = password if password else None
    with _open_with_win_lock_retry(lambda: py7zr.SevenZipFile(archive_path, mode="r", password=pw_arg)) as szf:
        if cancel_check is not None and cancel_check():
            raise _DownloadCancelled()
        if hasattr(szf, "needs_password") and szf.needs_password() and not pw_arg:
            raise _ArchivePasswordError(
                "Archive is password-protected (add passwords in Settings → Archive Passwords)"
            )
        infos = szf.list()
        total_uncompressed = 0
        max_target_len = 0
        for info in infos:
            fname = str(getattr(info, "filename", "") or "")
            if bool(getattr(info, "is_symlink", False)):
                raise ValueError(f"Unsafe 7z symlink: {fname}")
            if is_win_mode and _has_unsafe_member_colon(fname):
                raise ValueError(f"Unsafe 7z path: {fname}")
            norm_raw = fname.replace("\\", "/")
            if norm_raw.startswith("/") or any(p == ".." for p in norm_raw.split("/") if p):
                raise ValueError(f"Unsafe 7z path: {fname}")
            eff_rel = fname
            if is_win_mode:
                san_rel, _was_changed = _sanitize_archive_member_for_windows(fname)
                if san_rel:
                    eff_rel = san_rel
            target = (dest_dir / eff_rel).resolve()
            if not target.is_relative_to(dest_resolved):
                raise ValueError(f"Unsafe 7z path: {fname}")
            max_target_len = max(max_target_len, len(os.fspath(target)))
            total_uncompressed += max(0, int(getattr(info, "uncompressed", 0) or 0))
        for f_entry in getattr(szf, "files", ()) or ():
            raw_fn = str(getattr(f_entry, "filename", "") or "")
            if bool(getattr(f_entry, "is_symlink", False)):
                raise ValueError(f"Unsafe 7z symlink: {raw_fn}")
            if is_win_mode and raw_fn:
                san_fn, fn_changed = _sanitize_archive_member_for_windows(raw_fn)
                if fn_changed and san_fn:
                    f_entry.filename = san_fn
        _ensure_disk_space(dest_dir, total_uncompressed)
        if cancel_check is not None and cancel_check():
            raise _DownloadCancelled()
        extract_target: Path | str = (
            _win_long_fs_path(dest_dir, force=True) if (real_nt_fs and max_target_len >= 235) else dest_dir
        )
        szf.extractall(path=extract_target)


def _run_extractor_cmd(
    cmd: list[str],
    *,
    register_proc: Callable[[subprocess.Popen[bytes]], None] | None = None,
    unregister_proc: Callable[[subprocess.Popen[bytes]], None] | None = None,
) -> None:
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        **_popen_session_kwargs(),
    )
    if register_proc:
        register_proc(proc)
    try:
        _, stderr_b = proc.communicate(timeout=1800)
        if proc.returncode != 0:
            err_txt = (stderr_b or b"").decode("utf-8", errors="replace").strip()
            tool_name = re.split(r"[\\/]", str(cmd[0]))[-1] if cmd else "extractor"
            snippet = err_txt[-400:] if len(err_txt) > 400 else err_txt
            detail = f": {snippet}" if snippet else ""
            raise RuntimeError(f"{tool_name} failed (exit {proc.returncode}){detail}")
    except subprocess.TimeoutExpired:
        DownloadManager._kill_process_tree(proc)
        raise
    finally:
        if unregister_proc:
            unregister_proc(proc)


def extract_archive(
    archive_path: Path,
    *,
    passwords: list[str] | None = None,
    register_proc: Callable[[subprocess.Popen[bytes]], None] | None = None,
    unregister_proc: Callable[[subprocess.Popen[bytes]], None] | None = None,
    cancel_check: Callable[[], bool] | None = None,
) -> Path | None:
    """Auto-extract supported single and multi-part archives into a sibling subfolder."""
    if not archive_path.is_file():
        return None
    name = archive_path.name
    lower = name.lower()
    if not _is_extractable_archive_name(name):
        return None

    split_info = _split_archive_info(name)
    if split_info is not None and split_info[1] > 1:
        # Continuation volume (.part2.rar, .7z.002, .r00, etc.) — extracted via volume 1
        return None

    stem_dir_name = _archive_stem(archive_path)
    dest_dir = archive_path.parent / stem_dir_name
    if dest_dir.exists() and not dest_dir.is_dir():
        idx_c = 1
        while True:
            alt_dest = archive_path.parent / (f"{stem_dir_name}_extracted" if idx_c == 1 else f"{stem_dir_name}_extracted_{idx_c}")
            if not alt_dest.exists() or alt_dest.is_dir():
                dest_dir = alt_dest
                break
            idx_c += 1
    dest_existed = dest_dir.exists()

    def _cleanup_failed_dest() -> None:
        if not dest_existed and dest_dir.is_dir():
            _safe_rmtree(dest_dir)

    def _reset_dest_for_attempt() -> None:
        if not dest_existed and dest_dir.is_dir():
            _safe_rmtree(dest_dir)
        dest_dir.mkdir(parents=True, exist_ok=True)

    def _abort_if_cancelled() -> None:
        if cancel_check is not None and cancel_check():
            _cleanup_failed_dest()
            raise _DownloadCancelled()

    _abort_if_cancelled()

    sevenz = find_7z()
    bsdtar_bin = find_binary("bsdtar") or find_bsdtar()

    if lower.endswith((".tar.gz", ".tgz", ".tar.xz", ".txz", ".tar.bz2", ".tbz2", ".tar.zst", ".tzst", ".tar")):
        dest_dir.mkdir(parents=True, exist_ok=True)
        try:
            _safe_extract_tar(archive_path, dest_dir, cancel_check=cancel_check)
            return dest_dir
        except (_DownloadCancelled, _InsufficientDiskSpaceError, ValueError, _TAR_FILTER_ERR):
            _cleanup_failed_dest()
            raise
        except Exception as tar_exc:
            # For .tar.zst/.tzst ONLY when Python lacks zstd codec (ReadError/CompressionError), fall back to bsdtar or 7z
            if (
                lower.endswith((".tar.zst", ".tzst"))
                and isinstance(tar_exc, (tarfile.ReadError, _TAR_COMPRESSION_ERR))
                and (bsdtar_bin or sevenz)
            ):
                if bsdtar_bin:
                    _abort_if_cancelled()
                    _reset_dest_for_attempt()
                    try:
                        _run_extractor_cmd(
                            [bsdtar_bin, "-xf", _norm_cli_path(archive_path), "-C", _norm_cli_path(dest_dir)],
                            register_proc=register_proc,
                            unregister_proc=unregister_proc,
                        )
                        return dest_dir
                    except (_DownloadCancelled, _InsufficientDiskSpaceError, ValueError, _TAR_FILTER_ERR):
                        _cleanup_failed_dest()
                        raise
                    except Exception:
                        _abort_if_cancelled()
                if sevenz:
                    _abort_if_cancelled()
                    _reset_dest_for_attempt()
                    try:
                        _run_extractor_cmd(
                            [sevenz, "x", "-y", f"-o{_norm_cli_path(dest_dir)}", _norm_cli_path(archive_path)],
                            register_proc=register_proc,
                            unregister_proc=unregister_proc,
                        )
                        inner_tars = [p for p in dest_dir.iterdir() if p.is_file() and p.name.lower().endswith(".tar")]
                        if len(inner_tars) == 1:
                            inner_t = inner_tars[0]
                            _safe_extract_tar(inner_t, dest_dir, cancel_check=cancel_check)
                            try:
                                _safe_unlink(inner_t)
                            except OSError:
                                pass
                        return dest_dir
                    except (_DownloadCancelled, _InsufficientDiskSpaceError, ValueError, _TAR_FILTER_ERR):
                        _cleanup_failed_dest()
                        raise
                    except Exception:
                        _abort_if_cancelled()
            _cleanup_failed_dest()
            raise tar_exc

    clean_pwds: list[str] = []
    seen_pwds: set[str] = set()
    for p in passwords or []:
        s = str(p).rstrip("\r\n")
        if s.strip() and s not in seen_pwds:
            seen_pwds.add(s)
            clean_pwds.append(s)

    is_encrypted = detect_archive_file_encryption(archive_path) is True
    if is_encrypted and not clean_pwds:
        raise _ArchivePasswordError(
            "Archive is password-protected (add passwords in Settings → Archive Passwords)"
        )

    candidates = (clean_pwds + [""]) if is_encrypted else ([""] + clean_pwds)
    last_exc: Exception | None = None

    def _run_7z(pw: str) -> None:
        assert sevenz is not None
        cmd = [sevenz, "x", "-y"]
        if pw:
            cmd.append(f"-p{pw}")
        cmd.extend([f"-o{_norm_cli_path(dest_dir)}", _norm_cli_path(archive_path)])
        _run_extractor_cmd(
            cmd,
            register_proc=register_proc,
            unregister_proc=unregister_proc,
        )

    def _run_bsdtar(pw: str) -> None:
        assert bsdtar_bin is not None
        cmd = [bsdtar_bin]
        if pw:
            cmd.extend(["--passphrase", pw])
        cmd.extend(["-xf", _norm_cli_path(archive_path), "-C", _norm_cli_path(dest_dir)])
        _run_extractor_cmd(
            cmd,
            register_proc=register_proc,
            unregister_proc=unregister_proc,
        )

    def _is_non_password_fatal(exc: Exception) -> bool:
        if isinstance(exc, _InsufficientDiskSpaceError):
            return True
        msg = str(exc or "").lower()
        # 7-Zip emits "Headers Error in encrypted archive. Wrong password?" on bad passwords — never abort early!
        if any(
            tok in msg
            for tok in (
                "wrong password",
                "incorrect password",
                "bad password",
                "password required",
                "passphrase",
                "encrypted",
                "cannot open encrypted",
            )
        ):
            return False
        return any(
            tok in msg
            for tok in (
                "no space left on device",
                "disk full",
                "cannot find volume",
                "missing volume",
                "unexpected end of archive",
                "is not a zip file",
                "not a rar archive",
                "cannot open the file as archive",
                "headers error",
            )
        )

    def _password_failure_error() -> Exception:
        _cleanup_failed_dest()
        err_low = str(last_exc or "").lower()
        looks_pw_err = any(
            tok in err_low
            for tok in (
                "wrong password",
                "incorrect password",
                "bad password",
                "password required",
                "passphrase",
                "encrypted",
                "cannot open encrypted",
            )
        )
        if is_encrypted or looks_pw_err:
            if not clean_pwds:
                return _ArchivePasswordError(
                    "Archive is password-protected (add passwords in Settings → Archive Passwords)"
                )
            noun = "password" if len(clean_pwds) == 1 else "passwords"
            return _ArchivePasswordError(
                f"Archive is password-protected (none of {len(clean_pwds)} saved {noun} matched)"
            )
        if isinstance(last_exc, RuntimeError):
            return last_exc
        if last_exc is not None:
            return RuntimeError(str(last_exc))
        return RuntimeError("Archive extraction failed")

    if lower.endswith(".zip"):
        unzip_bin = find_binary("unzip")
        unsupported_aes = False
        for pw in candidates:
            _abort_if_cancelled()
            _reset_dest_for_attempt()
            try:
                _safe_extract_zip(archive_path, dest_dir, password=pw, cancel_check=cancel_check)
                return dest_dir
            except (_DownloadCancelled, _InsufficientDiskSpaceError):
                _cleanup_failed_dest()
                raise
            except ValueError:
                _cleanup_failed_dest()
                raise
            except NotImplementedError as exc:
                # Python stdlib zipfile does not support WinZip AES (compression method 99)
                unsupported_aes = True
                last_exc = exc
            except Exception as exc:
                _abort_if_cancelled()
                last_exc = exc
                if _is_non_password_fatal(exc):
                    _cleanup_failed_dest()
                    if isinstance(exc, RuntimeError):
                        raise
                    raise RuntimeError(str(exc)) from exc

            if sevenz:
                _abort_if_cancelled()
                _reset_dest_for_attempt()
                try:
                    _run_7z(pw)
                    return dest_dir
                except Exception as sz_exc:
                    _abort_if_cancelled()
                    last_exc = sz_exc
                    if _is_non_password_fatal(sz_exc):
                        _cleanup_failed_dest()
                        raise
            if bsdtar_bin and (pw or not is_encrypted):
                _abort_if_cancelled()
                _reset_dest_for_attempt()
                try:
                    _run_bsdtar(pw)
                    return dest_dir
                except Exception as bt_exc:
                    _abort_if_cancelled()
                    last_exc = bt_exc
                    if _is_non_password_fatal(bt_exc):
                        _cleanup_failed_dest()
                        raise
            if unzip_bin and not unsupported_aes:
                _abort_if_cancelled()
                _reset_dest_for_attempt()
                try:
                    uz_cmd = [unzip_bin, "-o"]
                    if pw:
                        uz_cmd.extend(["-P", pw])
                    uz_cmd.extend([_norm_cli_path(archive_path), "-d", _norm_cli_path(dest_dir)])
                    _run_extractor_cmd(
                        uz_cmd,
                        register_proc=register_proc,
                        unregister_proc=unregister_proc,
                    )
                    return dest_dir
                except Exception as uz_exc:
                    _abort_if_cancelled()
                    last_exc = uz_exc
                    if _is_non_password_fatal(uz_exc):
                        _cleanup_failed_dest()
                        raise
        if unsupported_aes and not sevenz and not bsdtar_bin:
            _cleanup_failed_dest()
            raise _ArchivePasswordError(
                "Archive uses AES encryption; install 7z (p7zip) or bsdtar (libarchive) to extract it"
            )
        raise _password_failure_error()

    is_split_rar_num = bool(re.search(r"\.rar\.\d{3}$", lower))
    is_split_tar_num = bool(
        re.search(r"\.(?:tgz|txz|tbz2|tzst|tar(?:\.(?:gz|xz|bz2|zst))?)\.\d{3}$", lower)
    )

    if lower.endswith(".rar") or is_split_rar_num:
        unrar = find_unrar()
        if is_encrypted and not unrar and not sevenz:
            _cleanup_failed_dest()
            raise RuntimeError(
                "Encrypted RAR archives require 7-Zip or WinRAR (Windows tar.exe / bsdtar cannot decrypt RAR)"
            )
        if unrar or sevenz or bsdtar_bin:
            for pw in candidates:
                if unrar and pw != "-":
                    _abort_if_cancelled()
                    _reset_dest_for_attempt()
                    try:
                        unrar_name = re.split(r"[\\/]", str(unrar))[-1].lower()
                        norm_arc = _norm_cli_path(archive_path)
                        norm_dest = _norm_cli_path(dest_dir)
                        if unrar_name in ("unrar-free", "unrar-free.exe"):
                            rar_cmd = [unrar, "-x", "-f"]
                            if pw:
                                rar_cmd.append(f"-p{pw}")
                            rar_cmd.extend([norm_arc, norm_dest])
                        else:
                            pw_arg = f"-p{pw}" if pw else "-p-"
                            sep_ch = "\\" if ("\\" in norm_dest or (os.name == "nt" and "nt" in sys.builtin_module_names)) else os.sep
                            dest_with_sep = norm_dest if norm_dest.endswith(("\\", "/")) else (norm_dest + sep_ch)
                            rar_cmd = [unrar, "x", "-y", "-o+", pw_arg, norm_arc, dest_with_sep]
                        _run_extractor_cmd(rar_cmd, register_proc=register_proc, unregister_proc=unregister_proc)
                        return dest_dir
                    except Exception as exc:
                        _abort_if_cancelled()
                        last_exc = exc
                        if _is_non_password_fatal(exc):
                            _cleanup_failed_dest()
                            raise
                if sevenz:
                    _abort_if_cancelled()
                    _reset_dest_for_attempt()
                    try:
                        _run_7z(pw)
                        return dest_dir
                    except Exception as exc:
                        _abort_if_cancelled()
                        last_exc = exc
                        if _is_non_password_fatal(exc):
                            _cleanup_failed_dest()
                            raise
                if bsdtar_bin and not is_encrypted and not pw:
                    _abort_if_cancelled()
                    _reset_dest_for_attempt()
                    try:
                        _run_bsdtar("")
                        return dest_dir
                    except Exception as exc:
                        _abort_if_cancelled()
                        last_exc = exc
                        if _is_non_password_fatal(exc):
                            _cleanup_failed_dest()
                            raise
            raise _password_failure_error()
        raise RuntimeError(
            "No RAR extractor available (install 7-Zip, WinRAR, or ensure Windows System32\\tar.exe / libarchive bsdtar is available)"
        )

    m_split_num = _SPLIT_NUM_RE.match(name)
    if lower.endswith(".7z") or m_split_num:
        has_py7zr = py7zr is not None
        if lower.endswith(".7z") and is_encrypted and not sevenz and not has_py7zr:
            _cleanup_failed_dest()
            raise RuntimeError(
                "Encrypted 7z archives require 7-Zip or py7zr (Windows tar.exe / bsdtar cannot decrypt 7z)"
            )
        if lower.endswith(".7z") and (sevenz or has_py7zr or bsdtar_bin):
            for pw in candidates:
                if sevenz:
                    _abort_if_cancelled()
                    _reset_dest_for_attempt()
                    try:
                        _run_7z(pw)
                        return dest_dir
                    except (_DownloadCancelled, _InsufficientDiskSpaceError, ValueError):
                        _cleanup_failed_dest()
                        raise
                    except Exception as exc:
                        _abort_if_cancelled()
                        last_exc = exc
                        if _is_non_password_fatal(exc):
                            _cleanup_failed_dest()
                            raise
                if has_py7zr:
                    _abort_if_cancelled()
                    _reset_dest_for_attempt()
                    try:
                        _safe_extract_py7zr(archive_path, dest_dir, password=pw, cancel_check=cancel_check)
                        return dest_dir
                    except (_DownloadCancelled, _InsufficientDiskSpaceError, ValueError):
                        _cleanup_failed_dest()
                        raise
                    except Exception as p7_exc:
                        _abort_if_cancelled()
                        last_exc = p7_exc
                        if _is_non_password_fatal(p7_exc):
                            _cleanup_failed_dest()
                            raise
                if bsdtar_bin and not is_encrypted and not pw:
                    _abort_if_cancelled()
                    _reset_dest_for_attempt()
                    try:
                        _run_bsdtar("")
                        return dest_dir
                    except Exception as exc:
                        _abort_if_cancelled()
                        last_exc = exc
                        if _is_non_password_fatal(exc):
                            _cleanup_failed_dest()
                            raise
            raise _password_failure_error()

        if m_split_num:
            if sevenz:
                for pw in candidates:
                    _abort_if_cancelled()
                    _reset_dest_for_attempt()
                    try:
                        _run_7z(pw)
                        if is_split_tar_num:
                            inner_files = [p for p in dest_dir.iterdir() if p.is_file()]
                            if len(inner_files) == 1 and inner_files[0].name.lower().endswith(
                                (".tar.gz", ".tgz", ".tar.xz", ".txz", ".tar.bz2", ".tbz2", ".tar.zst", ".tzst", ".tar")
                            ):
                                reassembled = inner_files[0]
                                _safe_extract_tar(reassembled, dest_dir, cancel_check=cancel_check)
                                try:
                                    _safe_unlink(reassembled)
                                except OSError:
                                    pass
                        return dest_dir
                    except (_DownloadCancelled, _InsufficientDiskSpaceError, ValueError, _TAR_FILTER_ERR):
                        _cleanup_failed_dest()
                        raise
                    except Exception as exc:
                        _abort_if_cancelled()
                        last_exc = exc
                        if _is_non_password_fatal(exc):
                            _cleanup_failed_dest()
                            raise
                raise _password_failure_error()

            # Pure-Python contiguous .001/.002/... byte-split volume reassembly fallback when 7-Zip is absent
            base_inner = m_split_num.group("base")
            if not base_inner.lower().endswith(".rar"):
                vols: list[Path] = []
                vol_idx = 1
                total_vol_bytes = 0
                while True:
                    cand_v = archive_path.parent / f"{base_inner}.{vol_idx:03d}"
                    if not cand_v.is_file():
                        if Path(f"{cand_v}.aetherpart").exists() or any(
                            (archive_path.parent / f"{base_inner}.{later_idx:03d}").exists()
                            for later_idx in range(vol_idx + 1, vol_idx + 16)
                        ):
                            _cleanup_failed_dest()
                            raise RuntimeError(f"Missing split archive volume: {cand_v.name}")
                        break
                    vols.append(cand_v)
                    total_vol_bytes += cand_v.stat().st_size
                    vol_idx += 1
                if vols:
                    _ensure_disk_space(archive_path.parent, total_vol_bytes)
                    joined_tmp = archive_path.parent / (
                        f".__aether_joined_{uuid.uuid4().hex[:8]}_{sanitize_filename(base_inner, 'joined.bin', unquote_name=False)}"
                    )
                    try:
                        with open(_win_long_fs_path(joined_tmp), "wb") as out_fp:
                            for vp in vols:
                                if cancel_check is not None and cancel_check():
                                    raise _DownloadCancelled()
                                with open(_win_long_fs_path(vp), "rb") as in_fp:
                                    while True:
                                        if cancel_check is not None and cancel_check():
                                            raise _DownloadCancelled()
                                        blk = in_fp.read(512 * 1024)
                                        if not blk:
                                            break
                                        out_fp.write(blk)
                        if not is_encrypted and detect_archive_file_encryption(joined_tmp) is True:
                            is_encrypted = True
                            if not clean_pwds:
                                raise _ArchivePasswordError(
                                    "Archive is password-protected (add passwords in Settings → Archive Passwords)"
                                )
                            candidates = clean_pwds + [""]
                        joined_low = base_inner.lower()
                        if joined_low.endswith(".zip"):
                            for pw in candidates:
                                _abort_if_cancelled()
                                _reset_dest_for_attempt()
                                try:
                                    _safe_extract_zip(joined_tmp, dest_dir, password=pw, cancel_check=cancel_check)
                                    break
                                except (_DownloadCancelled, _InsufficientDiskSpaceError, ValueError):
                                    raise
                                except Exception as z_exc:
                                    last_exc = z_exc
                                    if bsdtar_bin and (pw or not is_encrypted):
                                        _reset_dest_for_attempt()
                                        try:
                                            _run_extractor_cmd(
                                                (
                                                    [bsdtar_bin, "--passphrase", pw, "-xf", _norm_cli_path(joined_tmp), "-C", _norm_cli_path(dest_dir)]
                                                    if pw
                                                    else [bsdtar_bin, "-xf", _norm_cli_path(joined_tmp), "-C", _norm_cli_path(dest_dir)]
                                                ),
                                                register_proc=register_proc,
                                                unregister_proc=unregister_proc,
                                            )
                                            break
                                        except Exception as b_exc:
                                            last_exc = b_exc
                            else:
                                raise _password_failure_error()
                        elif joined_low.endswith(
                            (".tar.gz", ".tgz", ".tar.xz", ".txz", ".tar.bz2", ".tbz2", ".tar.zst", ".tzst", ".tar")
                        ):
                            _reset_dest_for_attempt()
                            try:
                                _safe_extract_tar(joined_tmp, dest_dir, cancel_check=cancel_check)
                            except (_DownloadCancelled, _InsufficientDiskSpaceError, ValueError, _TAR_FILTER_ERR):
                                raise
                            except (tarfile.ReadError, _TAR_COMPRESSION_ERR):
                                if joined_low.endswith((".tar.zst", ".tzst")) and bsdtar_bin:
                                    _reset_dest_for_attempt()
                                    _run_extractor_cmd(
                                        [bsdtar_bin, "-xf", _norm_cli_path(joined_tmp), "-C", _norm_cli_path(dest_dir)],
                                        register_proc=register_proc,
                                        unregister_proc=unregister_proc,
                                    )
                                else:
                                    raise
                        elif joined_low.endswith(".7z"):
                            if is_encrypted and not has_py7zr:
                                raise RuntimeError(
                                    "Encrypted split 7z archives require 7-Zip or py7zr (Windows tar.exe / bsdtar cannot decrypt 7z)"
                                )
                            if not has_py7zr and not bsdtar_bin:
                                raise RuntimeError("No 7-Zip / py7zr / bsdtar extractor available for split 7z archive")
                            for pw in candidates:
                                _abort_if_cancelled()
                                if has_py7zr:
                                    _reset_dest_for_attempt()
                                    try:
                                        _safe_extract_py7zr(joined_tmp, dest_dir, password=pw, cancel_check=cancel_check)
                                        break
                                    except (_DownloadCancelled, _InsufficientDiskSpaceError, ValueError):
                                        raise
                                    except Exception as p7_exc:
                                        last_exc = p7_exc
                                if bsdtar_bin and not is_encrypted and not pw:
                                    _reset_dest_for_attempt()
                                    try:
                                        _run_extractor_cmd(
                                            [bsdtar_bin, "-xf", _norm_cli_path(joined_tmp), "-C", _norm_cli_path(dest_dir)],
                                            register_proc=register_proc,
                                            unregister_proc=unregister_proc,
                                        )
                                        break
                                    except Exception as b_exc:
                                        last_exc = b_exc
                            else:
                                raise _password_failure_error()
                        else:
                            raise RuntimeError("No 7-Zip / bsdtar extractor available for split archive")
                    except Exception:
                        try:
                            _safe_unlink(joined_tmp)
                        except OSError:
                            pass
                        _cleanup_failed_dest()
                        raise
                    try:
                        _safe_unlink(joined_tmp)
                    except OSError:
                        pass
                    return dest_dir

        raise RuntimeError(
            "No 7z archive extractor available (install 7-Zip or ensure Windows System32\\tar.exe / py7zr is available)"
        )

    return None


def compute_file_sha256(file_path: Path) -> str:
    """Compute SHA-256 hex digest using C-accelerated hashlib.file_digest when available."""
    with open(file_path, "rb") as fp:
        if hasattr(hashlib, "file_digest"):
            return hashlib.file_digest(fp, "sha256").hexdigest()
        digest = hashlib.sha256()
        while True:
            block = fp.read(1024 * 1024)
            if not block:
                break
            digest.update(block)
        return digest.hexdigest()


class DownloadManager:
    """Schedules and executes concurrent HTTP, FTP, Data-URI, and yt-dlp downloads."""

    def __init__(
        self,
        db: Database,
        settings: AppSettings,
        on_update: Callable[[dict[str, Any]], None] | None = None,
        on_notify: Callable[[str, str], None] | None = None,
        on_toast: Callable[[str, str, str], None] | None = None,
        on_password_detected: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.db = db
        self.settings = settings
        self._on_update = on_update
        self._on_notify = on_notify
        self._on_toast = on_toast
        self._on_password_detected = on_password_detected
        self._item_passwords: dict[str, str] = {}
        self._set_passwords: dict[str, str] = {}

        self._lock = threading.RLock()
        self._broadcast_lock = threading.Lock()
        self._items: dict[str, DownloadItem] = {}
        for item in self.db.get_all_downloads():
            self._items[item.id] = item

        self._active_threads: dict[str, threading.Thread] = {}
        self._extra_threads: set[threading.Thread] = set()
        self._active_extract_procs: dict[str, set[subprocess.Popen[bytes]]] = {}
        self._extracting_sets: set[str] = set()
        self._downloaded_ready_ids: set[str] = set()
        self._manual_extract_cancels: dict[str, threading.Event] = {}
        self._delete_on_cancel: set[str] = set()
        self._stop_seed_flags: dict[str, threading.Event] = {}
        self._pause_flags: dict[str, threading.Event] = {}
        self._cancel_flags: dict[str, threading.Event] = {}
        self._active_part_paths: dict[str, Path] = {}
        self._cancelled_parts: dict[str, Path] = {}
        self._ytdlp_stems: dict[str, tuple[Path, str]] = {}
        self._cancelled_ytdlp_stems: dict[str, tuple[Path, str]] = {}
        self._last_progress_ts: dict[str, float] = {}
        self._webkit_cancels: dict[str, Callable[[], None]] = {}
        self._webkit_last_persist: dict[str, float] = {}
        self._backend_lock = threading.Lock()

        self._limiter = TokenBucketLimiter(settings.speed_limit_kbps)
        self.quotas = QuotaTracker(db)
        self.proxies = ProxyManager(db, self.quotas)
        self._reconnect_lock = threading.Lock()
        self._reconnect_pending = False
        self._reconnect_waiters: set[str] = set()
        self._reconnect_success_gen: int = 0
        self._last_reconnect_ok: dict[str, Any] = {}
        self._reconnect_proc: subprocess.Popen[bytes] | None = None
        self._last_auto_reconnect_mono: float = 0.0
        self._ip_probe_url: str = "https://api.ipify.org?format=json"
        self._reconnect_poll_attempts: int = 6
        self._reconnect_poll_interval: float = 1.0
        self.torrent_rpc = create_torrent_backend(settings.torrent_engine)
        self._single_conn_hosts: set[str] = set()
        self._host_chunk_caps: dict[str, tuple[int, float]] = {}
        self._speed_history: list[float] = [0.0] * 60
        self._peak_speed_bps: float = 0.0
        self._stop_manager = threading.Event()
        self._last_broadcast = 0.0

        self._scheduler_thread = threading.Thread(
            target=self._scheduler_loop, name="aether-scheduler", daemon=True
        )
        self._scheduler_thread.start()

    def set_callbacks(
        self,
        on_update: Callable[[dict[str, Any]], None] | None,
        on_notify: Callable[[str, str], None] | None = None,
        on_toast: Callable[[str, str, str], None] | None = None,
        on_password_detected: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self._on_update = on_update
        self._on_notify = on_notify
        self._on_toast = on_toast
        self._on_password_detected = on_password_detected

    def _split_set_key_for_item_locked(self, it: DownloadItem) -> str:
        """Compute canonical split-archive set key for an item (caller holds `_lock`)."""
        fname = (it.filename or "").strip()
        if not fname:
            return ""
        save_dir = Path(it.save_dir)
        sibling_names = {
            other.filename or ""
            for other in self._items.values()
            if other.save_dir == it.save_dir
        }
        info = self._split_set_key_for_name(fname, save_dir, sibling_names)
        if info is None:
            return ""
        dir_key = str(save_dir.resolve()) if save_dir.exists() else str(save_dir)
        return f"{dir_key}::{info[0]}"

    def _clear_sibling_archive_flags_locked(self, set_key: str, exclude_id: str = "") -> list[DownloadItem]:
        """Mark sibling volumes extracted & clear stale extraction errors across all sibling volumes of `set_key`."""
        if not set_key or "::" not in set_key or set_key.startswith("dir::"):
            return []
        dir_key, base_key = set_key.rsplit("::", 1)
        resolved_cache: dict[str, str] = {}
        same_dir_items: list[DownloadItem] = []
        for it in self._items.values():
            sd = it.save_dir
            if sd not in resolved_cache:
                p = Path(sd)
                resolved_cache[sd] = str(p.resolve()) if p.exists() else sd
            if resolved_cache[sd] == dir_key:
                same_dir_items.append(it)
        sibling_names = {it.filename or "" for it in same_dir_items}
        save_dir = Path(dir_key)
        updated: list[DownloadItem] = []
        for it in same_dir_items:
            if it.id == exclude_id:
                continue
            info = self._split_set_key_for_name(it.filename or "", save_dir, sibling_names)
            if info is not None and info[0] == base_key:
                changed = False
                if it.password_protected and not it.auto_extract:
                    it.auto_extract = True
                    changed = True
                if it.error.startswith("Download saved, but extraction failed:"):
                    it.error = ""
                    changed = True
                if changed:
                    updated.append(it)
        return updated

    def _candidate_passwords_for(self, download_id: str) -> list[str]:
        """Return ordered candidate archive passwords for `download_id` (including split-archive siblings)."""
        out: list[str] = []
        seen: set[str] = set()
        with self._lock:
            item_pw = (self._item_passwords.get(download_id) or "").rstrip("\r\n")
            set_pw = ""
            it = self._items.get(download_id)
            if it is not None:
                sk = self._split_set_key_for_item_locked(it)
                if sk:
                    set_pw = (self._set_passwords.get(sk) or "").rstrip("\r\n")
            saved = list(getattr(self.settings, "archive_passwords", []) or [])
        seed_list: list[str] = []
        if item_pw.strip():
            seed_list.append(item_pw)
        if set_pw.strip():
            seed_list.append(set_pw)
        for raw in seed_list + saved:
            s = str(raw).rstrip("\r\n")
            if s.strip() and s not in seen:
                seen.add(s)
                out.append(s)
        return out

    def set_archive_password(
        self,
        download_id: str,
        password: str,
        *,
        save_to_list: bool = True,
        extract_now: bool = False,
    ) -> dict[str, Any]:
        """Attach an archive password to a download, optionally save to Settings, and extract if completed."""
        pw = str(password or "").rstrip("\r\n")
        if not pw.strip():
            raise ValueError("Password cannot be empty")
        settings_updated = False
        extract_targets: list[Path] = []
        extract_set_key = ""
        already_extracting = False
        init_fname = "archive"
        manual_cancel_ev = threading.Event()
        with self._lock:
            it = self._items.get(download_id)
            if not it:
                raise ValueError("Download not found")
            init_fname = it.filename or "archive"
            self._item_passwords[download_id] = pw
            item_set_k = self._split_set_key_for_item_locked(it)
            if item_set_k:
                self._set_passwords[item_set_k] = pw
            it.password_protected = True
            if save_to_list:
                cur = list(getattr(self.settings, "archive_passwords", []) or [])
                if pw not in cur:
                    cur.append(pw)
                    self.settings.archive_passwords = cur
                    self.db.save_settings(self.settings)
                    settings_updated = True
            if it.status == "completed" and (extract_now or bool(it.auto_extract)):
                safe_fn = (it.filename or "").strip()
                save_root = Path(it.save_dir)
                cand = (save_root / safe_fn) if (safe_fn and safe_fn not in (".", "..")) else Path("")
                is_split_file = False
                set_k = ""
                if safe_fn and safe_fn not in (".", "..") and cand.is_file() and _is_extractable_archive_name(cand.name):
                    sibling_names = {
                        other.filename or ""
                        for other in self._items.values()
                        if other.save_dir == it.save_dir
                    }
                    split_info = self._split_set_key_for_name(cand.name, cand.parent, sibling_names)
                    if split_info is None:
                        extract_targets = [cand]
                        set_k = str(cand.resolve())
                    else:
                        is_split_file = True
                        set_k = f"{cand.parent.resolve()}::{split_info[0]}"
                        v1 = self._find_ready_multipart_volume1(cand, exclude_download_id=download_id)
                        if v1 is not None:
                            extract_targets = [v1]
                elif safe_fn and safe_fn not in (".", "..") and cand.is_dir():
                    try:
                        root_res = save_root.resolve()
                        cand_res = cand.resolve()
                        if cand_res != root_res and cand_res.is_relative_to(root_res):
                            extract_targets = self._find_top_level_archives_in_dir(cand)
                            if extract_targets:
                                set_k = f"dir::{cand_res}"
                    except OSError:
                        extract_targets = []
                if not extract_targets and is_split_file:
                    # Continuation volume waiting for sibling volumes — keep password saved without false extraction
                    self.db.upsert_download(it)
                elif not extract_targets:
                    raise FileNotFoundError(f"Archive not found on disk: {cand}")
                elif set_k and set_k in self._extracting_sets:
                    already_extracting = True
                    extract_targets = []
                    self.db.upsert_download(it)
                else:
                    if set_k:
                        self._extracting_sets.add(set_k)
                        extract_set_key = set_k
                    self._manual_extract_cancels[download_id] = manual_cancel_ev
                    it.status = "extracting"
                    it.error = ""
                    self.db.upsert_download(it)
            else:
                if it.status != "completed":
                    it.auto_extract = True
                self.db.upsert_download(it)

        self._emit_update(force=True)

        if extract_targets:
            def _manual_extract(
                arc_targets: list[Path] = extract_targets,
                fallback_name: str = init_fname,
                set_key: str = extract_set_key,
                m_cancel: threading.Event = manual_cancel_ev,
            ) -> None:
                fname = fallback_name
                extracted_any = False
                try:
                    pwds = self._candidate_passwords_for(download_id)
                    for arc_target in arc_targets:
                        extracted_dir = extract_archive(
                            arc_target,
                            passwords=pwds,
                            register_proc=lambda p: self._register_extract_proc(p, download_id),
                            unregister_proc=lambda p: self._unregister_extract_proc(p, download_id),
                            cancel_check=lambda: self._stop_manager.is_set() or m_cancel.is_set(),
                        )
                        if extracted_dir is not None:
                            extracted_any = True
                    with self._lock:
                        item_done = self._items.get(download_id)
                        changed_items: list[DownloadItem] = []
                        if item_done and not m_cancel.is_set():
                            item_done.status = "completed"
                            item_done.error = ""
                            if extracted_any:
                                item_done.auto_extract = True
                                changed_items.extend(self._clear_sibling_archive_flags_locked(set_key, exclude_id=download_id))
                            changed_items.append(item_done)
                            self.db.upsert_downloads_batch(changed_items)
                            fname = item_done.filename
                    if extracted_any and not m_cancel.is_set() and self._on_toast:
                        self._on_toast("Archive Extracted", f"{fname} unpacked successfully.", "success")
                except _DownloadCancelled:
                    pass
                except Exception as exc:
                    if self._stop_manager.is_set():
                        # Leave status='extracting' in DB so startup _recover_interrupted warns honestly
                        return
                    if not m_cancel.is_set():
                        with self._lock:
                            item_err = self._items.get(download_id)
                            if item_err:
                                item_err.status = "completed"
                                if isinstance(exc, _ArchivePasswordError):
                                    item_err.password_protected = True
                                item_err.error = f"Download saved, but extraction failed: {str(exc)[:220]}"
                                self.db.upsert_download(item_err)
                                fname = item_err.filename
                        if self._on_toast:
                            self._on_toast("Extraction Failed", f"{fname}: {str(exc)[:180]}", "error")
                finally:
                    with self._lock:
                        if set_key:
                            self._extracting_sets.discard(set_key)
                        if self._manual_extract_cancels.get(download_id) is m_cancel:
                            self._manual_extract_cancels.pop(download_id, None)
                        self._extra_threads.discard(threading.current_thread())
                    self._emit_update(force=True)

            t = threading.Thread(target=_manual_extract, name=f"aether-extract-{download_id}", daemon=True)
            with self._lock:
                self._extra_threads.add(t)
            t.start()

        return {
            "ok": True,
            "settings_updated": settings_updated,
            "extracting": bool(extract_targets) or already_extracting,
        }

    def _check_incoming_archive_bytes(
        self,
        download_id: str,
        head_bytes: bytes,
        tail_bytes: bytes = b"",
        total_bytes: int = 0,
    ) -> bool | None:
        """Detect password-protected archives right as bytes start arriving (zero extra requests)."""
        res = detect_archive_encryption(head_bytes, tail_bytes=tail_bytes, total_bytes=total_bytes)
        if res is True:
            event_payload: dict[str, Any] | None = None
            toast_msg: tuple[str, str, str] | None = None
            with self._lock:
                it = self._items.get(download_id)
                if not it or it.password_protected:
                    return True
                it.password_protected = True
                self.db.upsert_download(it)
                has_pwds = bool(self._candidate_passwords_for(download_id))
                fname = it.filename
                pkg = it.package_name
                split_info = _split_archive_info(fname)
                is_continuation = split_info is not None and split_info[1] > 1
                event_payload = {
                    "id": download_id,
                    "filename": fname,
                    "package_name": pkg,
                    "has_passwords": has_pwds,
                    "is_continuation": is_continuation,
                }
                if has_pwds:
                    toast_msg = (
                        "Password-Protected Archive",
                        f"{fname} is encrypted — will try your saved Archive Passwords on extract.",
                        "warning",
                    )
                else:
                    toast_msg = (
                        "Password-Protected Archive",
                        f"{fname} is encrypted — no passwords saved yet. Click to enter a password.",
                        "warning",
                    )
            self._emit_update(force=True)
            if event_payload and self._on_password_detected:
                try:
                    self._on_password_detected(event_payload)
                except Exception:
                    pass
            elif toast_msg and self._on_toast:
                try:
                    self._on_toast(*toast_msg)
                except Exception:
                    pass
        return res

    def _reserved_filenames(self, save_dir: Path, exclude_id: str) -> set[str]:
        """Return lowercased filenames already owned by other items in save_dir."""
        target_dir = str(save_dir.resolve()) if save_dir.exists() else str(save_dir)
        reserved: set[str] = set()
        resolved_cache: dict[str, str] = {}
        with self._lock:
            for did, it in self._items.items():
                if did == exclude_id or not it.filename:
                    continue
                sd = it.save_dir
                it_dir = resolved_cache.get(sd)
                if it_dir is None:
                    p = Path(sd)
                    it_dir = str(p.resolve()) if p.exists() else sd
                    resolved_cache[sd] = it_dir
                if it_dir == target_dir:
                    reserved.add(it.filename.lower())
        return reserved

    def _register_extract_proc(self, proc: subprocess.Popen[bytes], download_id: str = "") -> None:
        key = download_id or "_global"
        with self._lock:
            self._active_extract_procs.setdefault(key, set()).add(proc)

    def _unregister_extract_proc(self, proc: subprocess.Popen[bytes], download_id: str = "") -> None:
        key = download_id or "_global"
        with self._lock:
            bucket = self._active_extract_procs.get(key)
            if bucket is not None:
                bucket.discard(proc)
                if not bucket:
                    self._active_extract_procs.pop(key, None)

    @staticmethod
    def _split_set_key_for_name(name: str, save_dir: Path, sibling_names: set[str]) -> tuple[str, int] | None:
        """Return (base_key, volume_number) including old-style .rar + .r00 pairs."""
        info = _split_archive_info(name)
        if info is not None:
            return info
        low = name.lower()
        if low.endswith(".rar") and not _PART_RAR_RE.match(name):
            stem = name[:-4].lower()
            has_old_vol = any(
                (m := _OLD_RAR_VOL_RE.match(sn)) is not None and m.group("base").lower() == stem
                for sn in sibling_names
            )
            if not has_old_vol:
                try:
                    has_old_vol = any(
                        p.is_file() and (m := _OLD_RAR_VOL_RE.match(p.name)) is not None and m.group("base").lower() == stem
                        for p in save_dir.iterdir()
                    )
                except OSError:
                    has_old_vol = False
            if has_old_vol:
                return stem, 1
        return None

    @classmethod
    def _find_top_level_archives_in_dir(cls, dir_path: Path) -> list[Path]:
        """Return all top-level extractable archive volume-1 targets inside a directory."""
        targets: list[Path] = []
        try:
            top_files = sorted(
                (p for p in dir_path.iterdir() if p.is_file() and _is_extractable_archive_name(p.name)),
                key=lambda p: p.name.lower(),
            )
            sibling_names = {p.name for p in top_files}
            seen_sets: set[str] = set()
            for cand in top_files:
                split_info = cls._split_set_key_for_name(cand.name, dir_path, sibling_names)
                if split_info is None:
                    targets.append(cand)
                elif split_info[1] == 1 and split_info[0] not in seen_sets:
                    seen_sets.add(split_info[0])
                    targets.append(cand)
        except OSError:
            pass
        return targets

    def _find_ready_multipart_volume1(
        self,
        finished_path: Path,
        *,
        exclude_download_id: str | None = None,
    ) -> Path | None:
        """If finished_path is part of a multi-part archive and all sibling items completed, return volume 1."""
        save_dir = finished_path.parent
        dir_res = str(save_dir.resolve()) if save_dir.exists() else str(save_dir)
        resolved_cache: dict[str, str] = {}
        with self._lock:
            same_dir_items: list[tuple[str, DownloadItem]] = []
            for did, it in self._items.items():
                sd = it.save_dir
                it_dir = resolved_cache.get(sd)
                if it_dir is None:
                    p = Path(sd)
                    it_dir = str(p.resolve()) if p.exists() else sd
                    resolved_cache[sd] = it_dir
                if it_dir == dir_res:
                    same_dir_items.append((did, it))
            sibling_names = {it.filename or "" for _did, it in same_dir_items}
            info = self._split_set_key_for_name(finished_path.name, save_dir, sibling_names)
            if info is None:
                return None
            base_key, _vol = info
            for did, it in same_dir_items:
                if exclude_download_id and did == exclude_download_id:
                    continue
                it_info = self._split_set_key_for_name(it.filename or "", save_dir, sibling_names)
                if it_info is None or it_info[0] != base_key:
                    continue
                if it.status not in ("completed", "extracting") and did not in self._downloaded_ready_ids:
                    return None
        # Find volume 1 on disk in save_dir (handles .part1.rar, .001, and old-style .rar + .r00)
        try:
            disk_entries = [p for p in save_dir.iterdir() if p.is_file()]
            all_names = sibling_names | {p.name for p in disk_entries}
            for cand in disk_entries:
                c_info = self._split_set_key_for_name(cand.name, save_dir, all_names)
                if c_info is not None and c_info[0] == base_key and c_info[1] == 1:
                    return cand
        except OSError:
            pass
        return None

    def _has_active_torrents(self, exclude_id: str | None = None) -> bool:
        with self._lock:
            for did, it in self._items.items():
                if did == exclude_id or it.engine != "torrent":
                    continue
                if it.status in ("downloading", "seeding"):
                    return True
                t = self._active_threads.get(did)
                if t is not None and t.is_alive():
                    return True
            return False

    def _sync_torrent_backend(self, exclude_id: str | None = None) -> None:
        """Switch BitTorrent backend cleanly when user preference changes and no other torrent is active."""
        with self._backend_lock:
            with self._lock:
                preferred = self.settings.torrent_engine
                if self._has_active_torrents(exclude_id=exclude_id):
                    return
            desired = resolve_torrent_engine_id(preferred)
            current_id = getattr(self.torrent_rpc, "engine_id", "")
            if desired not in ("", "none") and desired != current_id:
                try:
                    self.torrent_rpc.shutdown()
                except Exception:
                    pass
                self.torrent_rpc = create_torrent_backend(preferred)
                # Clear backend-specific torrent_gid on paused/queued torrents so stale GIDs aren't sent to new engine
                cleared: list[DownloadItem] = []
                with self._lock:
                    for it in self._items.values():
                        if it.engine == "torrent" and it.torrent_gid and it.status not in ("downloading", "seeding"):
                            it.torrent_gid = ""
                            cleared.append(it)
                    if cleared:
                        self.db.upsert_downloads_batch(cleared)

    def update_settings(self, settings: AppSettings) -> None:
        with self._lock:
            prev = self.settings
            prev_proxy_sig = (
                str(getattr(prev, "proxy_mode", "off") or "off"),
                bool(getattr(prev, "proxy_bypass_debrid", True)),
                bool(getattr(prev, "proxy_capture_affinity", True)),
                str(getattr(prev, "proxy_hosts_filter", "") or ""),
                bool(getattr(prev, "quota_auto_resume", True)),
                bool(getattr(prev, "dual_stack_failover", True)),
            )
            self.settings = settings
            self._limiter.set_limit_kbps(settings.speed_limit_kbps)
            new_proxy_sig = (
                str(getattr(settings, "proxy_mode", "off") or "off"),
                bool(getattr(settings, "proxy_bypass_debrid", True)),
                bool(getattr(settings, "proxy_capture_affinity", True)),
                str(getattr(settings, "proxy_hosts_filter", "") or ""),
                bool(getattr(settings, "quota_auto_resume", True)),
                bool(getattr(settings, "dual_stack_failover", True)),
            )
        if prev_proxy_sig != new_proxy_sig:
            self._refresh_quota_paused_items()
        self._sync_torrent_backend()
        with self._backend_lock:
            rpc = self.torrent_rpc
        try:
            rpc.update_global_limits(
                settings.speed_limit_kbps,
                settings.torrent_upload_limit_kbps,
                max_peers=settings.torrent_max_peers,
                sequential=settings.torrent_sequential,
                enable_dht=settings.torrent_enable_dht,
                require_encryption=settings.torrent_require_encryption,
                listen_port=settings.torrent_listen_port,
            )
        except TypeError:
            rpc.update_global_limits(
                settings.speed_limit_kbps,
                settings.torrent_upload_limit_kbps,
                max_peers=settings.torrent_max_peers,
                sequential=settings.torrent_sequential,
            )

    def _reconcile_proxy_routes_locked(
        self,
        *,
        now_wall: float | None = None,
        reconcile_routes: bool = True,
    ) -> list[DownloadItem]:
        """Reconcile non-running item route badges and refresh/wake quota-paused items (caller holds `_lock`)."""
        ts = time.time() if now_wall is None else now_wall
        mode = str(getattr(self.settings, "proxy_mode", "off") or "off").strip().lower()
        hosts_filter = str(getattr(self.settings, "proxy_hosts_filter", "") or "")
        bypass_debrid = bool(getattr(self.settings, "proxy_bypass_debrid", True))
        auto_resume = bool(getattr(self.settings, "quota_auto_resume", True))

        live_labels: dict[str, str] = {}
        if reconcile_routes and mode in ("auto_rotate", "always_proxy"):
            try:
                for p in self.proxies.list_proxies(for_ui=True):
                    if isinstance(p, dict) and p.get("id") and bool(p.get("healthy", p.get("enabled", True))):
                        clean_l = re.sub(r"[\x00-\x1f\x7f]+", " ", str(p.get("label") or "")).strip()[:80]
                        live_labels[str(p["id"])] = clean_l
            except Exception:
                live_labels = {}

        changed: list[DownloadItem] = []
        for it in self._items.values():
            if it.status not in ("queued", "paused", "failed"):
                continue
            item_changed = False
            is_deb = self._is_debrid_item(it)
            raw_hk = (
                it.host_key
                or host_key_from_url(it.url)
                or host_key_from_url(it.resolved_url or "")
            ).strip().lower()
            eff_hk = "" if (is_deb and bypass_debrid) else raw_hk

            eff_target_url = self._target_url_for_item(it)

            if reconcile_routes:
                low_u = (it.url or "").lower()
                if low_u.startswith("data:"):
                    eff_eng = "data"
                elif low_u.startswith(("ftp://", "ftps://")):
                    eff_eng = "ftp"
                elif low_u.startswith("magnet:"):
                    eff_eng = "torrent"
                else:
                    eff_eng = it.engine

                cur_rid = str(it.route_id or "direct").strip() or "direct"
                cur_lbl = str(it.route_label or "")
                ds_enabled = bool(getattr(self.settings, "dual_stack_failover", True))
                if (
                    eff_eng in ("data", "ftp", "torrent")
                    or (it.url and is_loopback_url(it.url))
                    or (is_deb and bypass_debrid)
                    or (
                        mode in ("auto_rotate", "always_proxy")
                        and not ProxyManager._matches_hosts_filter(hosts_filter, eff_hk, it.url)
                    )
                ):
                    target_rid, target_lbl = "direct", ""
                elif mode not in ("auto_rotate", "always_proxy"):
                    if (
                        ds_enabled
                        and eff_hk
                        and is_ip_scoped_quota_host(eff_hk, it.url)
                        and self.quotas.get_active_cooldown(eff_hk, "direct") > ts
                    ):
                        try:
                            rt = self.proxies.select_route(
                                self.settings,
                                host_key=eff_hk,
                                url=it.url,
                                target_url=eff_target_url,
                                is_debrid=is_deb,
                                preferred_route_id=cur_rid if cur_rid in DUAL_STACK_DIRECT_IDS else "",
                                allow_dns_lookup=False,
                            )
                        except NoHealthyProxyError:
                            rt = RouteSpec.direct()
                        target_rid = rt.route_id
                        target_lbl = "" if rt.route_id == "direct" else rt.label
                    else:
                        target_rid, target_lbl = "direct", ""
                elif cur_rid in DUAL_STACK_DIRECT_IDS:
                    ds_cands = (
                        self.proxies._dual_stack_route_ids(
                            self.settings,
                            eff_hk,
                            it.url,
                            target_url=eff_target_url,
                            now=ts,
                            allow_dns_lookup=False,
                        )
                        if (mode == "auto_rotate" and ds_enabled and eff_hk)
                        else []
                    )
                    if (
                        cur_rid in ds_cands
                        and self.quotas.get_active_cooldown(eff_hk, "direct") > ts
                        and self.quotas.get_active_cooldown(eff_hk, cur_rid) <= ts
                        and not live_labels
                    ):
                        rt_ds = ProxyManager._mint_dual_stack_route(cur_rid)
                        target_rid, target_lbl = rt_ds.route_id, rt_ds.label
                    else:
                        try:
                            rt = self.proxies.select_route(
                                self.settings,
                                host_key=eff_hk,
                                url=it.url,
                                target_url=eff_target_url,
                                is_debrid=is_deb,
                                allow_dns_lookup=False,
                            )
                        except NoHealthyProxyError:
                            rt = RouteSpec.direct()
                        target_rid = rt.route_id
                        target_lbl = (
                            ""
                            if rt.route_id == "direct"
                            else re.sub(r"[\x00-\x1f\x7f]+", " ", str(rt.label or "")).strip()[:80]
                        )
                elif cur_rid != "direct":
                    pid = base_proxy_id(cur_rid)
                    keep = pid in live_labels
                    if (
                        keep
                        and mode == "auto_rotate"
                        and it.quality_label != "Captured"
                        and not is_ip_scoped_quota_host(eff_hk, it.url)
                    ):
                        keep = False
                    if keep:
                        target_rid = cur_rid
                        target_lbl = live_labels[pid] or cur_lbl
                    else:
                        try:
                            rt = self.proxies.select_route(
                                self.settings,
                                host_key=eff_hk,
                                url=it.url,
                                target_url=eff_target_url,
                                is_debrid=is_deb,
                                allow_dns_lookup=False,
                            )
                        except NoHealthyProxyError:
                            rt = RouteSpec.direct()
                        target_rid = rt.route_id
                        target_lbl = (
                            ""
                            if rt.route_id == "direct"
                            else re.sub(r"[\x00-\x1f\x7f]+", " ", str(rt.label or "")).strip()[:80]
                        )
                elif mode == "always_proxy" or (
                    mode == "auto_rotate"
                    and eff_hk
                    and is_ip_scoped_quota_host(eff_hk, it.url)
                    and self.quotas.get_active_cooldown(eff_hk, "direct") > ts
                ):
                    try:
                        rt = self.proxies.select_route(
                            self.settings,
                            host_key=eff_hk,
                            url=it.url,
                            target_url=eff_target_url,
                            is_debrid=is_deb,
                            allow_dns_lookup=False,
                        )
                    except NoHealthyProxyError:
                        rt = RouteSpec.direct()
                    target_rid = rt.route_id
                    target_lbl = (
                        ""
                        if rt.route_id == "direct"
                        else re.sub(r"[\x00-\x1f\x7f]+", " ", str(rt.label or "")).strip()[:80]
                    )
                else:
                    target_rid, target_lbl = "direct", ""

                if it.route_id != target_rid or it.route_label != target_lbl:
                    it.route_id = target_rid
                    it.route_label = target_lbl
                    item_changed = True

            if it.status == "paused" and it.quota_reset_at > 0.0 and it.engine != "webkit":
                if raw_hk:
                    cands = self.proxies.candidate_route_ids(
                        self.settings,
                        raw_hk,
                        url=it.url,
                        target_url=eff_target_url,
                        is_debrid=is_deb,
                        allow_dns_lookup=False,
                    )
                    if not cands:
                        # Under always_proxy with 0 healthy proxies, keep active quota timer paused rather than
                        # falsely seeing 0.0 cooldown and waking into an immediate NoHealthyProxyError failure.
                        if 0.0 < it.quota_reset_at <= ts and auto_resume and not self._reconnect_pending:
                            it.status = "queued"
                            it.quota_reset_at = 0.0
                            it.error = ""
                            it.speed_bps = 0.0
                            it.upload_bps = 0.0
                            it.eta_seconds = 0
                            item_changed = True
                    else:
                        cur_cd = self.quotas.get_earliest_cooldown(raw_hk, cands)
                        if cur_cd <= ts:
                            if "direct" in cands and self.quotas.get_active_cooldown(raw_hk, "direct") <= ts:
                                self.quotas.clear_cooldown(raw_hk, route_id="direct")
                            if auto_resume and not self._reconnect_pending:
                                it.status = "queued"
                                it.quota_reset_at = 0.0
                                it.error = ""
                                it.speed_bps = 0.0
                                it.upload_bps = 0.0
                                it.eta_seconds = 0
                                item_changed = True
                            elif it.quota_reset_at > ts:
                                it.quota_reset_at = ts
                                item_changed = True
                        elif abs(cur_cd - float(it.quota_reset_at)) > 0.5:
                            it.quota_reset_at = cur_cd
                            item_changed = True
                elif 0.0 < it.quota_reset_at <= ts and auto_resume and not self._reconnect_pending:
                    it.status = "queued"
                    it.quota_reset_at = 0.0
                    it.error = ""
                    it.speed_bps = 0.0
                    it.upload_bps = 0.0
                    it.eta_seconds = 0
                    item_changed = True

            if item_changed:
                changed.append(it)

        if changed:
            self.db.upsert_downloads_batch(changed)
        return changed

    @staticmethod
    def _target_url_for_item(it: DownloadItem) -> str:
        hk = str(getattr(it, "host_key", "") or "").strip().lower()
        raw_u = str(getattr(it, "url", "") or "").strip()
        if getattr(it, "engine", "") == "mega" or hk == "mega" or parse_mega_url(raw_u) is not None:
            return ""
        res = str(getattr(it, "resolved_url", "") or "").strip()
        if res and res.startswith(("http://", "https://")) and not is_loopback_url(res):
            return res
        return ""

    def _prewarm_dual_stack_for_paused(self) -> None:
        """Warm target dual-stack DNS cache OUTSIDE `self._lock` for quota-paused & direct-cooled queued items."""
        now_ts = time.time()
        with self._lock:
            if self._reconnect_pending or not bool(getattr(self.settings, "dual_stack_failover", True)):
                return
            targets: list[tuple[str, str]] = []
            for it in self._items.values():
                if not it.url:
                    continue
                hk = (
                    it.host_key
                    or host_key_from_url(it.url)
                    or host_key_from_url(it.resolved_url or "")
                ).strip().lower()
                if (it.status == "paused" and it.quota_reset_at > 0.0) or (
                    it.status == "queued" and hk and self.quotas.get_active_cooldown(hk, "direct") > now_ts
                ):
                    eff_u = self._target_url_for_item(it) or it.url
                    targets.append((eff_u, hk))
        if not targets:
            return
        fam_fn = getattr(self.proxies, "detect_local_ip_families", None)
        ds_fn = getattr(self.proxies, "resolve_target_dual_stack_order", None)
        if not callable(fam_fn) or not callable(ds_fn):
            return
        if not fam_fn().get("dual_stack"):
            return
        seen: set[tuple[str, str]] = set()
        for u, hk in targets:
            if (u, hk) not in seen:
                seen.add((u, hk))
                try:
                    ds_fn(u, hk, allow_dns_lookup=True)
                except Exception:
                    pass

    def reconcile_proxy_routes(self, *, emit: bool = True) -> int:
        """Reconcile non-active item proxy badges (`Via:`) and refresh/wake eligible quota-paused downloads."""
        self._prewarm_dual_stack_for_paused()
        with self._lock:
            changed = self._reconcile_proxy_routes_locked(reconcile_routes=True)
        if changed and emit:
            self._emit_update(force=True)
        return len(changed)

    def _refresh_quota_paused_items(self) -> int:
        """Internal settings-change reconciliation hook (keeps `reconcile_proxy_routes()` single-dispatch from bridge)."""
        self._prewarm_dual_stack_for_paused()
        with self._lock:
            changed = self._reconcile_proxy_routes_locked(reconcile_routes=True)
        if changed:
            self._emit_update(force=True)
        return len(changed)

    def _record_zero_if_idle(self) -> None:
        """Append an immediate 0.0 throughput sample when all active transfers stop."""
        with self._lock:
            total_speed = sum(
                i.speed_bps for i in self._items.values() if i.status == "downloading"
            )
            if total_speed <= 0.0 and self._speed_history and self._speed_history[-1] > 0.0:
                self._speed_history.append(0.0)
                if len(self._speed_history) > 60:
                    self._speed_history.pop(0)

    def get_snapshot(self) -> dict[str, Any]:
        with self._lock:
            ordered = sorted(
                self._items.values(),
                key=lambda x: (x.priority, x.created_at),
                reverse=True,
            )
            total_speed = sum(
                item.speed_bps for item in ordered if item.status == "downloading"
            )
            if total_speed > self._peak_speed_bps:
                self._peak_speed_bps = total_speed
            active_count = sum(
                1 for item in ordered if item.status in ("downloading", "extracting", "seeding")
            )
            queued_count = sum(1 for item in ordered if item.status == "queued")
            downloads_list = [item.to_dict(for_ui=True) for item in ordered]
            speed_hist = list(self._speed_history)
            peak_speed = self._peak_speed_bps
        return {
            "downloads": downloads_list,
            "total_speed_bps": total_speed,
            "peak_speed_bps": peak_speed,
            "active_count": active_count,
            "queued_count": queued_count,
            "speed_history": speed_hist,
            "quotas": self.quotas.get_snapshot(),
        }

    def _emit_update(self, force: bool = False) -> None:
        now = time.monotonic()
        with self._broadcast_lock:
            if not force and (now - self._last_broadcast) < 0.22:
                return
            self._last_broadcast = now
        if self._on_update:
            try:
                self._on_update(self.get_snapshot())
            except Exception:
                pass

    @staticmethod
    def _torrent_infohash_for_item(item: DownloadItem) -> str:
        """Extract normalized uppercase 40-char hex infohash for a torrent DownloadItem, or ''."""
        if item.engine != "torrent":
            return ""
        for cand in (item.url, item.resolved_url):
            if cand and cand.lower().startswith("magnet:"):
                h = _normalize_infohash_hex(str(parse_magnet_url(cand).get("info_hash") or ""))
                if h:
                    return h
        b64_data = load_torrent_b64_from_resolved(item.resolved_url or "")
        if b64_data:
            try:
                meta = parse_torrent_bytes(base64.b64decode(b64_data))
                h = _normalize_infohash_hex(str(meta.get("info_hash") or ""))
                if h:
                    return h
            except Exception:
                pass
        return ""

    def _has_active_torrent_infohash(self, item: DownloadItem, extra_active: set[str] | None = None) -> tuple[bool, str]:
        """Check whether another live/queued torrent already shares `item`'s infohash (caller holds `_lock`)."""
        if item.engine != "torrent":
            return False, ""
        ih = self._torrent_infohash_for_item(item)
        if not ih:
            return False, ""
        if extra_active is not None and ih in extra_active:
            return True, ih
        for did, existing in self._items.items():
            if did == item.id or existing.engine != "torrent":
                continue
            if existing.status in ("queued", "downloading", "seeding", "extracting"):
                if self._torrent_infohash_for_item(existing) == ih:
                    return True, ih
        return False, ih

    def enqueue_items(self, items: list[DownloadItem]) -> list[DownloadItem]:
        added: list[DownloadItem] = []
        to_persist: list[DownloadItem] = []
        has_any_torrent = any(item.engine == "torrent" for item in items)
        with self._lock:
            existing_hashes: dict[str, DownloadItem] = {}
            if has_any_torrent:
                for existing in self._items.values():
                    if existing.engine == "torrent" and existing.status in ("queued", "downloading", "paused", "seeding", "extracting"):
                        eh = self._torrent_infohash_for_item(existing)
                        if eh:
                            existing_hashes[eh] = existing
            for item in items:
                if item.engine == "torrent":
                    raw_b64_bytes: bytes | None = None
                    ih_new = ""
                    if (item.resolved_url or "").startswith("torrent-b64://"):
                        try:
                            raw_b64_bytes = base64.b64decode(item.resolved_url[len("torrent-b64://") :])
                            meta = parse_torrent_bytes(raw_b64_bytes)
                            ih_new = _normalize_infohash_hex(str(meta.get("info_hash") or ""))
                        except Exception:
                            raw_b64_bytes = None
                    if not ih_new:
                        ih_new = self._torrent_infohash_for_item(item)
                    if ih_new and ih_new in existing_hashes:
                        dup = existing_hashes[ih_new]
                        if dup.status == "paused":
                            dup.status = "queued"
                            dup.error = ""
                            to_persist.append(dup)
                        added.append(dup)
                        continue
                    # Only persist .torrent payload to disk AFTER deduplication confirms this is a new transfer
                    if raw_b64_bytes is not None and ih_new:
                        try:
                            item.resolved_url = save_torrent_bytes_to_disk(raw_b64_bytes, ih_new.lower())
                        except Exception:
                            pass
                    if ih_new:
                        existing_hashes[ih_new] = item
                self._items[item.id] = item
                to_persist.append(item)
                added.append(item)
            if to_persist:
                self.db.upsert_downloads_batch(to_persist, allow_resurrect=True)
        self._emit_update(force=True)
        return added

    def move_to_top(self, download_id: str) -> None:
        """Promote a download to highest priority."""
        with self._lock:
            item = self._items.get(download_id)
            if not item:
                return
            max_prio = max((i.priority for i in self._items.values()), default=0)
            item.priority = max_prio + 1
            self.db.upsert_download(item)
        self._emit_update(force=True)

    def force_start(self, download_id: str) -> None:
        """Start a download immediately regardless of max_concurrent slots."""
        with self._lock:
            item = self._items.get(download_id)
            if not item or item.status in ("downloading", "extracting", "seeding", "completed"):
                return
            is_dup, _ih = self._has_active_torrent_infohash(item)
            if is_dup:
                item.error = "This torrent is already active in your download queue"
                self.db.upsert_download(item)
                early_emit = True
            else:
                early_emit = False
                max_prio = max((i.priority for i in self._items.values()), default=0)
                item.priority = max_prio + 1
                item.error = ""
                item.quota_reset_at = 0.0
                if item.host_key and self._earliest_item_cooldown(item) > 0.0:
                    self.quotas.clear_cooldown(item.host_key)
                if download_id in self._active_threads and self._active_threads[download_id].is_alive():
                    # Previous worker is still unwinding from pause; queue with top priority so scheduler starts it immediately
                    item.status = "queued"
                    self.db.upsert_download(item)
                    early_emit = True
                else:
                    pause_ev = threading.Event()
                    cancel_ev = threading.Event()
                    self._pause_flags[item.id] = pause_ev
                    self._cancel_flags[item.id] = cancel_ev
                    item.status = "downloading"
                    self.db.upsert_download(item)
                    worker = threading.Thread(
                        target=self._run_worker,
                        args=(item.id, pause_ev, cancel_ev),
                        name=f"aether-dl-force-{item.id}",
                        daemon=True,
                    )
                    self._active_threads[item.id] = worker
                    worker.start()
        self._emit_update(force=True)
        if early_emit:
            return

    def compute_sha256(self, download_id: str) -> str:
        """Compute and persist SHA-256 hash of a completed download file."""
        with self._lock:
            item = self._items.get(download_id)
            if not item:
                raise ValueError("Download not found")
            if item.status != "completed":
                raise ValueError("SHA-256 can only be computed for completed downloads")
            file_path = Path(item.save_dir) / item.filename

        if not file_path.exists():
            raise FileNotFoundError(f"File not found on disk: {file_path}")
        if file_path.is_dir():
            raise ValueError("SHA-256 verification is only supported for single files, not multi-file folders")

        digest = compute_file_sha256(file_path)
        with self._lock:
            item = self._items.get(download_id)
            if item:
                item.sha256 = digest
                self.db.upsert_download(item)
        self._emit_update(force=True)
        return digest

    def pause(self, download_id: str) -> None:
        torrent_gid = ""
        wk_cancel: Callable[[], None] | None = None
        with self._backend_lock:
            rpc = self.torrent_rpc
        with self._lock:
            item = self._items.get(download_id)
            if not item:
                return
            if download_id in self._stop_seed_flags and self._stop_seed_flags[download_id].is_set():
                return
            if download_id in self._pause_flags:
                self._pause_flags[download_id].set()
            wk_cancel = self._webkit_cancels.pop(download_id, None)
            if item.torrent_gid:
                torrent_gid = item.torrent_gid
            if item.status in ("queued", "downloading", "seeding"):
                item.status = "paused"
                item.speed_bps = 0.0
                item.upload_bps = 0.0
                item.eta_seconds = 0
                if wk_cancel is not None:
                    item.error = "Browser stream paused (use Verify in App to re-capture)"
                self.db.upsert_download(item)
        if wk_cancel:
            try:
                wk_cancel()
            except Exception:
                pass
        if torrent_gid:
            rpc.pause(torrent_gid)
        self._record_zero_if_idle()
        self._emit_update(force=True)

    def stop_seeding(self, download_id: str) -> None:
        """Finish a seeding BitTorrent download cleanly without deleting downloaded files.

        Signals the active worker to stop seeding and run full post-download completion
        (auto-extraction, file-size finalization, and notifications).
        """
        torrent_gid = ""
        has_live_worker = False
        with self._backend_lock:
            rpc = self.torrent_rpc
        with self._lock:
            item = self._items.get(download_id)
            if not item or item.status != "seeding":
                return
            t = self._active_threads.get(download_id)
            has_live_worker = bool(t is not None and t.is_alive())
            if has_live_worker:
                ev = self._stop_seed_flags.setdefault(download_id, threading.Event())
                ev.set()
            else:
                torrent_gid = item.torrent_gid
                item.torrent_gid = ""
                item.status = "completed"
                item.speed_bps = 0.0
                item.upload_bps = 0.0
                item.eta_seconds = 0
                item.completed_at = item.completed_at or time.time()
                self.db.upsert_download(item)
        if not has_live_worker:
            if torrent_gid:
                rpc.remove(torrent_gid)
            self._record_zero_if_idle()
            self._emit_update(force=True)

    def clear_host_cooldown(self, host_key: str, route_id: str | None = None) -> int:
        """Clear a host's quota cooldown (for one route or all routes) and re-queue eligible downloads."""
        if not host_key:
            return 0
        self.quotas.clear_cooldown(host_key, route_id=route_id)
        resumed: list[DownloadItem] = []
        updated_paused: list[DownloadItem] = []
        with self._lock:
            for it in self._items.values():
                if it.host_key == host_key and it.status == "paused" and it.quota_reset_at > 0.0:
                    rem_cd = 0.0 if route_id is None else self._earliest_item_cooldown(it)
                    if rem_cd <= 0.0:
                        it.status = "queued"
                        it.quota_reset_at = 0.0
                        it.error = ""
                        it.speed_bps = 0.0
                        it.upload_bps = 0.0
                        it.eta_seconds = 0
                        resumed.append(it)
                    elif rem_cd != it.quota_reset_at:
                        it.quota_reset_at = rem_cd
                        updated_paused.append(it)
            to_persist = resumed + updated_paused
            if to_persist:
                self.db.upsert_downloads_batch(to_persist, allow_resurrect=True)
        self._emit_update(force=True)
        return len(resumed)

    def resume(self, download_id: str) -> None:
        emit = False
        with self._lock:
            item = self._items.get(download_id)
            if not item:
                return
            if item.status in ("paused", "failed"):
                emit = True
                is_dup, _ih = self._has_active_torrent_infohash(item)
                if is_dup:
                    item.error = "This torrent is already active in your download queue"
                    self.db.upsert_download(item)
                else:
                    if item.host_key and self._earliest_item_cooldown(item) > 0.0:
                        self.quotas.clear_cooldown(item.host_key)
                    item.status = "queued"
                    item.error = ""
                    item.quota_reset_at = 0.0
                    item.speed_bps = 0.0
                    item.upload_bps = 0.0
                    item.eta_seconds = 0
                    self.db.upsert_download(item)
        if emit:
            self._emit_update(force=True)

    def retry(self, download_id: str) -> None:
        with self._lock:
            item = self._items.get(download_id)
            if not item or item.status in ("downloading", "extracting", "seeding"):
                return
            is_dup, _ih = self._has_active_torrent_infohash(item)
            if is_dup:
                item.error = "This torrent is already active in your download queue"
                self.db.upsert_download(item)
            else:
                if item.host_key and self._earliest_item_cooldown(item) > 0.0:
                    self.quotas.clear_cooldown(item.host_key)
                was_failed = item.status == "failed"
                item.status = "queued"
                item.error = ""
                item.quota_reset_at = 0.0
                item.speed_bps = 0.0
                item.upload_bps = 0.0
                item.eta_seconds = 0
                if was_failed and item.engine in ("http", "mega", "ftp") and not item.chunks:
                    part_cand = Path(item.save_dir) / f"{item.filename}.aetherpart"
                    if not (part_cand.exists() and part_cand.stat().st_size > 0):
                        item.downloaded_bytes = 0
                self.db.upsert_download(item)
        self._emit_update(force=True)

    def remove(self, download_id: str, delete_file: bool = False) -> None:
        target_path: Path | None = None
        part_path: Path | None = None
        ytdlp_stem_info: tuple[Path, str] | None = None
        torrent_gid = ""
        wk_cancel: Callable[[], None] | None = None
        extract_procs: list[subprocess.Popen[bytes]] = []
        with self._backend_lock:
            rpc = self.torrent_rpc
        with self._lock:
            item = self._items.get(download_id)
            if not item:
                return
            has_live_worker = download_id in self._active_threads and self._active_threads[download_id].is_alive()
            if delete_file and has_live_worker:
                self._delete_on_cancel.add(download_id)
            if download_id in self._cancel_flags:
                self._cancel_flags[download_id].set()
            if download_id in self._pause_flags:
                self._pause_flags[download_id].set()
            m_cancel = self._manual_extract_cancels.get(download_id)
            if m_cancel is not None:
                m_cancel.set()
            self._downloaded_ready_ids.discard(download_id)
            extract_procs = list(self._active_extract_procs.pop(download_id, set()))
            self._item_passwords.pop(download_id, None)
            wk_cancel = self._webkit_cancels.pop(download_id, None)
            ytdlp_stem_info = self._ytdlp_stems.pop(download_id, None)
            if ytdlp_stem_info is not None and has_live_worker:
                self._cancelled_ytdlp_stems[download_id] = ytdlp_stem_info
            self._last_progress_ts.pop(download_id, None)
            torrent_gid = item.torrent_gid
            torrent_file_ref = (
                item.resolved_url[len("torrent-file://") :]
                if (item.resolved_url or "").startswith("torrent-file://")
                else ""
            )
            safe_fn = (item.filename or "").strip()
            save_root = Path(item.save_dir)
            if safe_fn and safe_fn not in (".", ".."):
                target_path = save_root / safe_fn
                part_path = self._active_part_paths.get(download_id) or Path(f"{target_path}.aetherpart")
            else:
                target_path = None
                part_path = self._active_part_paths.get(download_id)
            if part_path is not None and has_live_worker:
                self._cancelled_parts[download_id] = part_path
            del self._items[download_id]
            still_referenced_tf = bool(
                torrent_file_ref
                and any((it.resolved_url or "") == f"torrent-file://{torrent_file_ref}" for it in self._items.values())
            )
            self.db.delete_download(download_id)
            if torrent_file_ref and not still_referenced_tf:
                try:
                    _safe_unlink(torrent_file_ref)
                except OSError:
                    pass

        for ep in extract_procs:
            self._kill_process_tree(ep)

        if wk_cancel:
            try:
                wk_cancel()
            except Exception:
                pass
        if torrent_gid:
            try:
                rpc.remove(torrent_gid, delete_files=delete_file)
            except TypeError:
                rpc.remove(torrent_gid)
        if part_path and part_path.exists():
            try:
                _safe_unlink(part_path)
            except OSError:
                pass
        if ytdlp_stem_info is not None:
            yd_dir, yd_stem = ytdlp_stem_info
            try:
                for p in yd_dir.iterdir():
                    if p.is_file() and p.name.startswith(f"{yd_stem}.") and (
                        p.name.endswith((".part", ".ytdl")) or ".f" in p.name[len(yd_stem):]
                    ):
                        _safe_unlink(p)
            except OSError:
                pass
        if delete_file and target_path and target_path.exists():
            try:
                root_res = save_root.resolve()
                tgt_res = target_path.resolve()
                if tgt_res != root_res and tgt_res.is_relative_to(root_res):
                    if target_path.is_dir():
                        _safe_rmtree(target_path)
                    else:
                        _safe_unlink(target_path)
            except OSError:
                pass
        self._record_zero_if_idle()
        self._emit_update(force=True)

    def start_all(self) -> None:
        now_wall = time.time()
        with self._lock:
            claimed_hashes: set[str] = set()
            changed: list[DownloadItem] = []
            auto_resume = bool(getattr(self.settings, "quota_auto_resume", True))
            for item in self._items.values():
                if (item.status in ("failed", "paused")) and item.engine != "webkit":
                    if item.status == "paused" and item.quota_reset_at > 0.0 and item.host_key and auto_resume:
                        # Keep quota-paused items paused (with a fresh countdown) while EVERY candidate route is still
                        # cooling down; the scheduler auto-resumes them exactly when the earliest route frees up.
                        cd = self._earliest_item_cooldown(item)
                        if cd > now_wall:
                            if abs(cd - float(item.quota_reset_at)) > 0.5:
                                item.quota_reset_at = cd
                                changed.append(item)
                            continue
                    is_dup, ih = self._has_active_torrent_infohash(item, extra_active=claimed_hashes)
                    if is_dup:
                        continue
                    if ih:
                        claimed_hashes.add(ih)
                    item.status = "queued"
                    item.error = ""
                    item.quota_reset_at = 0.0
                    item.speed_bps = 0.0
                    item.upload_bps = 0.0
                    item.eta_seconds = 0
                    changed.append(item)
            if changed:
                self.db.upsert_downloads_batch(changed)
        self._emit_update(force=True)

    def retry_failed(self) -> int:
        """Re-queue all failed non-webkit downloads and return how many were requeued."""
        changed: list[DownloadItem] = []
        with self._lock:
            claimed_hashes: set[str] = set()
            for item in self._items.values():
                if item.status == "failed" and item.engine != "webkit":
                    is_dup, ih = self._has_active_torrent_infohash(item, extra_active=claimed_hashes)
                    if is_dup:
                        continue
                    if ih:
                        claimed_hashes.add(ih)
                    item.status = "queued"
                    item.error = ""
                    item.quota_reset_at = 0.0
                    item.speed_bps = 0.0
                    item.upload_bps = 0.0
                    item.eta_seconds = 0
                    if item.engine in ("http", "mega", "ftp") and not item.chunks:
                        part_cand = Path(item.save_dir) / f"{item.filename}.aetherpart"
                        if not (part_cand.exists() and part_cand.stat().st_size > 0):
                            item.downloaded_bytes = 0
                    changed.append(item)
            if changed:
                self.db.upsert_downloads_batch(changed)
        if changed:
            self._emit_update(force=True)
        return len(changed)

    def pause_all(self) -> None:
        wk_cancels: list[Callable[[], None]] = []
        torrent_gids: list[str] = []
        changed: list[DownloadItem] = []
        with self._lock:
            for did, item in list(self._items.items()):
                if did in self._stop_seed_flags and self._stop_seed_flags[did].is_set():
                    continue
                if did in self._pause_flags:
                    self._pause_flags[did].set()
                wk_cb = self._webkit_cancels.pop(did, None)
                if wk_cb:
                    wk_cancels.append(wk_cb)
                if item.torrent_gid:
                    torrent_gids.append(item.torrent_gid)
                if item.status in ("queued", "downloading", "seeding"):
                    item.status = "paused"
                    item.speed_bps = 0.0
                    item.upload_bps = 0.0
                    item.eta_seconds = 0
                    if wk_cb is not None:
                        item.error = "Browser stream paused (use Verify in App to re-capture)"
                    changed.append(item)
            if changed:
                self.db.upsert_downloads_batch(changed)
        for wk_cb in wk_cancels:
            try:
                wk_cb()
            except Exception:
                pass
        with self._backend_lock:
            rpc = self.torrent_rpc
        for tgid in torrent_gids:
            rpc.pause(tgid)
        self._record_zero_if_idle()
        self._emit_update(force=True)

    # ---------------- WebKit Fallback Transfer Hooks ----------------

    def register_webkit_download(
        self,
        item: DownloadItem,
        cancel_cb: Callable[[], None],
    ) -> DownloadItem:
        """Register an active WebKitGTK Download stream directly into the transfer queue."""
        save_dir = Path(item.save_dir or self.settings.download_dir)
        save_dir.mkdir(parents=True, exist_ok=True)
        with self._lock:
            reserved = self._reserved_filenames(save_dir, item.id)
            unique_target = _unique_target_path(save_dir, item.filename, reserved=reserved)
            item.save_dir = str(save_dir)
            item.filename = unique_target.name
            item.engine = "webkit"
            item.status = "downloading"
            item.error = ""
            item.speed_bps = 0.0
            item.eta_seconds = 0
            self._items[item.id] = item
            self._webkit_cancels[item.id] = cancel_cb
            self._webkit_last_persist[item.id] = time.monotonic()
            self._last_progress_ts[item.id] = time.monotonic()
            self.db.upsert_download(item, allow_resurrect=True)
        self._emit_update(force=True)
        return item

    def update_webkit_progress(
        self,
        download_id: str,
        downloaded_bytes: int,
        total_bytes: int,
        speed_bps: float,
    ) -> None:
        now = time.monotonic()
        persist_snap: tuple[int, int, float, int] | None = None
        with self._lock:
            item = self._items.get(download_id)
            if not item or item.status != "downloading":
                return
            self._last_progress_ts[download_id] = now
            item.downloaded_bytes = max(0, int(downloaded_bytes))
            if total_bytes > 0:
                item.total_bytes = int(total_bytes)
            item.speed_bps = max(0.0, float(speed_bps))
            rem = max(0, item.total_bytes - item.downloaded_bytes)
            item.eta_seconds = int(rem / item.speed_bps) if (item.total_bytes > 0 and item.speed_bps > 1) else 0
            last_map = getattr(self, "_webkit_last_persist", None)
            if last_map is None:
                last_map = {}
                self._webkit_last_persist = last_map
            if now - last_map.get(download_id, 0.0) >= 1.5:
                last_map[download_id] = now
                persist_snap = (item.total_bytes, item.downloaded_bytes, item.speed_bps, item.eta_seconds)
        if persist_snap is not None:
            self.db.update_download_progress(
                download_id,
                total_bytes=persist_snap[0],
                downloaded_bytes=persist_snap[1],
                speed_bps=persist_snap[2],
                eta_seconds=persist_snap[3],
            )
        self._emit_update()

    def finish_webkit_download(
        self,
        download_id: str,
        part_path: Path,
        target_path: Path,
    ) -> None:
        """Promote a finished WebKit .aetherpart file, record quota, and run optional extraction."""
        do_extract = False
        host_key = ""
        notify_msg: tuple[str, str] | None = None
        final_target = target_path

        with self._lock:
            self._webkit_cancels.pop(download_id, None)
            if hasattr(self, "_webkit_last_persist"):
                self._webkit_last_persist.pop(download_id, None)
            item = self._items.get(download_id)
            if not item:
                if part_path.exists():
                    try:
                        _safe_unlink(part_path)
                    except OSError:
                        pass
                return
            if part_path.exists():
                if final_target.exists() and part_path.resolve() != final_target.resolve():
                    reserved = self._reserved_filenames(final_target.parent, download_id)
                    final_target = _unique_target_path(final_target.parent, final_target.name, reserved=reserved)
                try:
                    _safe_replace(part_path, final_target)
                except OSError:
                    shutil.move(str(part_path), str(final_target))
                actual_size = final_target.stat().st_size
            elif final_target.exists():
                actual_size = final_target.stat().st_size
            else:
                actual_size = item.downloaded_bytes

            item.filename = final_target.name
            item.category = infer_category(final_target.name)
            item.extra_headers = _scrub_cookie_header(item.extra_headers)
            item.total_bytes = actual_size if actual_size > 0 else item.total_bytes
            item.downloaded_bytes = item.total_bytes
            item.speed_bps = 0.0
            item.eta_seconds = 0
            host_key = item.host_key
            same_dir_names = {
                it.filename or ""
                for it in self._items.values()
                if it.save_dir == item.save_dir
            }
            split_info = self._split_set_key_for_name(
                final_target.name,
                final_target.parent,
                same_dir_names,
            )
            extract_target: Path | None = None
            extract_set_key = ""
            if bool(item.auto_extract) and final_target.is_file() and _is_extractable_archive_name(final_target.name):
                if split_info is None:
                    extract_target = final_target
                else:
                    set_k = f"{final_target.parent.resolve()}::{split_info[0]}"
                    if set_k not in self._extracting_sets:
                        cand_v1 = self._find_ready_multipart_volume1(final_target, exclude_download_id=download_id)
                        if cand_v1 is not None:
                            self._extracting_sets.add(set_k)
                            extract_set_key = set_k
                            extract_target = cand_v1
            elif final_target.is_file() and _is_extractable_archive_name(final_target.name) and not item.password_protected:
                if detect_archive_file_encryption(final_target) is True:
                    item.password_protected = True
            do_extract = extract_target is not None
            wk_extract_cancel = threading.Event()
            if do_extract:
                item.status = "extracting"
                self._manual_extract_cancels[download_id] = wk_extract_cancel
            else:
                item.status = "completed"
                item.completed_at = time.time()
                notify_msg = ("Download Completed", f"{item.filename} is ready in {item.save_dir}")
            self.db.upsert_download(item)

        if host_key and actual_size > 0:
            self.quotas.record_transfer(host_key, actual_size)

        if do_extract and extract_target is not None:
            self._record_zero_if_idle()
            self._emit_update(force=True)

            def _extract_worker(
                arc_target: Path = extract_target,
                set_key: str = extract_set_key,
                m_cancel: threading.Event = wk_extract_cancel,
            ) -> None:
                def _wk_cancel_check() -> bool:
                    return self._stop_manager.is_set() or m_cancel.is_set()

                try:
                    if detect_archive_file_encryption(arc_target) is True:
                        with self._lock:
                            it_enc = self._items.get(download_id)
                            if it_enc and not it_enc.password_protected:
                                it_enc.password_protected = True
                                self.db.upsert_download(it_enc)
                    first_pwds = self._candidate_passwords_for(download_id)
                    try:
                        extract_archive(
                            arc_target,
                            passwords=first_pwds,
                            register_proc=lambda p: self._register_extract_proc(p, download_id),
                            unregister_proc=lambda p: self._unregister_extract_proc(p, download_id),
                            cancel_check=_wk_cancel_check,
                        )
                    except _ArchivePasswordError:
                        retry_pwds = self._candidate_passwords_for(download_id)
                        if retry_pwds != first_pwds and retry_pwds:
                            extract_archive(
                                arc_target,
                                passwords=retry_pwds,
                                register_proc=lambda p: self._register_extract_proc(p, download_id),
                                unregister_proc=lambda p: self._unregister_extract_proc(p, download_id),
                                cancel_check=_wk_cancel_check,
                            )
                        else:
                            raise
                    with self._lock:
                        it = self._items.get(download_id)
                        if it and not m_cancel.is_set():
                            it.status = "completed"
                            it.error = ""
                            it.auto_extract = True
                            it.completed_at = time.time()
                            changed_sibs = self._clear_sibling_archive_flags_locked(set_key, exclude_id=download_id)
                            changed_sibs.append(it)
                            self.db.upsert_downloads_batch(changed_sibs)
                            if self._on_notify and self.settings.notifications:
                                self._on_notify("Download Completed", f"{it.filename} is ready in {it.save_dir}")
                except _DownloadCancelled:
                    pass
                except Exception as exc:
                    with self._lock:
                        it = self._items.get(download_id)
                        if it and not self._stop_manager.is_set() and not m_cancel.is_set():
                            # File download itself completed; record non-fatal extraction warning
                            it.status = "completed"
                            it.completed_at = it.completed_at or time.time()
                            if isinstance(exc, _ArchivePasswordError):
                                it.password_protected = True
                            it.error = f"Download saved, but extraction failed: {str(exc)[:220]}"
                            self.db.upsert_download(it)
                finally:
                    with self._lock:
                        if set_key:
                            self._extracting_sets.discard(set_key)
                        if self._manual_extract_cancels.get(download_id) is m_cancel:
                            self._manual_extract_cancels.pop(download_id, None)
                        self._extra_threads.discard(threading.current_thread())
                    self._record_zero_if_idle()
                    self._emit_update(force=True)

            ext_t = threading.Thread(target=_extract_worker, name=f"aether-wk-ext-{download_id}", daemon=True)
            with self._lock:
                self._extra_threads.add(ext_t)
            ext_t.start()
            return

        if notify_msg and self._on_notify and self.settings.notifications:
            self._on_notify(*notify_msg)
        self._record_zero_if_idle()
        self._emit_update(force=True)

    def fail_webkit_download(self, download_id: str, error: str) -> None:
        with self._lock:
            self._webkit_cancels.pop(download_id, None)
            if hasattr(self, "_webkit_last_persist"):
                self._webkit_last_persist.pop(download_id, None)
            item = self._items.get(download_id)
            if not item or item.status in ("paused", "completed", "extracting"):
                return
            item.status = "failed"
            item.speed_bps = 0.0
            item.eta_seconds = 0
            item.error = self._redact_err(error)[:300]
            self.db.upsert_download(item)
            if self._on_notify and self.settings.notifications:
                self._on_notify("Download Failed", f"{item.filename}: {item.error}")
        self._record_zero_if_idle()
        self._emit_update(force=True)

    def clear_completed(self) -> None:
        with self._lock:
            removed_ids = self.db.clear_completed_downloads()
            candidate_refs: list[str] = []
            for did in removed_ids:
                removed = self._items.pop(did, None)
                if removed and (removed.resolved_url or "").startswith("torrent-file://"):
                    candidate_refs.append(removed.resolved_url[len("torrent-file://") :])
            if candidate_refs:
                still_in_use = {
                    it.resolved_url[len("torrent-file://") :]
                    for it in self._items.values()
                    if (it.resolved_url or "").startswith("torrent-file://")
                }
                for ref in set(candidate_refs):
                    if ref and ref not in still_in_use:
                        try:
                            _safe_unlink(ref)
                        except OSError:
                            pass
        self._emit_update(force=True)

    def shutdown(self) -> None:
        self._stop_manager.set()
        if self._scheduler_thread.is_alive():
            self._scheduler_thread.join(timeout=1.0)
        self.pause_all()
        with self._lock:
            procs = [p for bucket in self._active_extract_procs.values() for p in bucket]
            threads = list(self._active_threads.values()) + list(self._extra_threads)
        for proc in procs:
            if os.name == "nt":
                self._kill_process_tree(proc)
            else:
                killpg_fn = getattr(os, "killpg", None)
                try:
                    if callable(killpg_fn):
                        killpg_fn(proc.pid, signal.SIGTERM)
                    else:
                        proc.terminate()
                except Exception:
                    try:
                        proc.terminate()
                    except Exception:
                        pass
        deadline = time.monotonic() + 2.5
        for t in threads:
            if t is threading.current_thread():
                continue
            rem = max(0.05, deadline - time.monotonic())
            if rem <= 0.05 and not t.is_alive():
                continue
            t.join(timeout=rem)
        for proc in procs:
            self._kill_process_tree(proc)
        with self._backend_lock:
            self.torrent_rpc.shutdown()
        rec_proc = self._reconnect_proc
        if rec_proc is not None:
            self._kill_process_tree(rec_proc)
        self.proxies.shutdown()

    def _redact_err(self, text: Any, extra_pw: str = "") -> str:
        raw = str(text or "")
        if not raw:
            return ""
        step1 = redact_proxy_secrets(raw, [extra_pw] if extra_pw else None)
        return self.proxies.redact_error(step1)

    @staticmethod
    def _is_debrid_item(item: DownloadItem) -> bool:
        if item.quality_label == "Debrid Direct":
            return True
        if item.quality_label == "Captured" and str(item.route_id or "direct").strip() != "direct":
            return False
        low_res = (item.resolved_url or "").lower()
        return any(hint in low_res for hint in DEBRID_CDN_HINTS)

    def _earliest_item_cooldown(self, item: DownloadItem) -> float:
        eff_hk = (
            item.host_key
            or host_key_from_url(item.url)
            or host_key_from_url(item.resolved_url or "")
        ).strip().lower()
        if not eff_hk:
            return 0.0
        cands = self.proxies.candidate_route_ids(
            self.settings,
            eff_hk,
            url=item.url,
            target_url=self._target_url_for_item(item),
            is_debrid=self._is_debrid_item(item),
            allow_dns_lookup=False,
        )
        if not cands:
            now = time.time()
            return float(item.quota_reset_at) if float(item.quota_reset_at or 0.0) > now else 0.0
        return self.quotas.get_earliest_cooldown(eff_hk, cands)

    def _adaptive_http_slice_bytes(self, transferred_bytes: int = 0) -> int:
        if self._limiter._rate_bps > 0 or int(getattr(self.settings, "speed_limit_kbps", 0) or 0) > 0:
            return HTTP_SLICE_THROTTLED
        if transferred_bytes >= 16 * 1024 * 1024:
            return HTTP_SLICE_MAX
        if transferred_bytes >= 2 * 1024 * 1024:
            return HTTP_SLICE_MID
        return HTTP_SLICE_BASE

    def _iter_http_stream(
        self,
        resp: Any,
        stop_check: Callable[[], bool] | None = None,
        *,
        initial_offset: int = 0,
        first_slice_cap: int = 0,
        remaining_fn: Callable[[], int] | None = None,
    ) -> Iterator[bytes]:
        """Yield adaptively scaled slices (64 KiB throttled; 256 KiB -> 512 KiB -> 1 MiB unlimited).

        Honours `remaining_fn` dynamically so bisected straggler chunks never wait to buffer bytes
        beyond their clamped `end` bound, and flushes slow streams every ~80ms for smooth progress.
        """
        transferred = max(0, int(initial_offset))
        buf = bytearray()
        first_yielded = False
        last_yield_ts = time.monotonic()
        try:
            for chunk in resp.iter_bytes():
                if not chunk:
                    continue
                if remaining_fn is not None:
                    rem_budget = remaining_fn()
                    if rem_budget <= 0:
                        if buf:
                            out = bytes(buf)
                            buf.clear()
                            yield out
                        return
                    if len(buf) + len(chunk) > rem_budget:
                        keep_n = max(0, rem_budget - len(buf))
                        if keep_n > 0:
                            buf.extend(chunk[:keep_n])
                        if buf:
                            out = bytes(buf)
                            buf.clear()
                            yield out
                        return
                buf.extend(chunk)
                while buf:
                    target = self._adaptive_http_slice_bytes(transferred + len(buf))
                    if not first_yielded and first_slice_cap > 0:
                        target = min(target, first_slice_cap)
                    if remaining_fn is not None:
                        rem_now = remaining_fn()
                        if rem_now <= 0:
                            out = bytes(buf)
                            buf.clear()
                            yield out
                            return
                        target = min(target, rem_now)
                    now_ts = time.monotonic()
                    if (
                        len(buf) < target
                        and (now_ts - last_yield_ts) < 0.08
                        and not (stop_check is not None and stop_check())
                    ):
                        break
                    take = min(len(buf), target)
                    out = bytes(buf[:take])
                    del buf[:take]
                    transferred += len(out)
                    first_yielded = True
                    last_yield_ts = now_ts
                    yield out
                    if stop_check is not None and stop_check():
                        return
        except Exception:
            if buf:
                out = bytes(buf)
                buf.clear()
                yield out
            raise
        if buf:
            yield bytes(buf)

    def _probe_direct_ip(self, probe_url: str | None = None) -> str:
        """Query current direct exit IP bypassing all proxies and environment proxy variables."""
        target = str(probe_url or self._ip_probe_url or "https://api.ipify.org?format=json")
        try:
            with make_http_client(
                proxy_url=None,
                target_url="",
                trust_env=False,
                follow_redirects=True,
                timeout=httpx.Timeout(6.0, connect=4.0),
            ) as client:
                resp = client.get(target, headers={"Accept": "application/json, text/plain;q=0.9"})
            if resp.status_code >= 400:
                return ""
            try:
                payload = resp.json()
                if isinstance(payload, dict):
                    raw_ip = payload.get("ip") or payload.get("origin") or payload.get("query") or ""
                    clean_ip = str(raw_ip).split(",")[0].strip()[:64]
                    if clean_ip:
                        return clean_ip
            except Exception:
                pass
            txt = resp.text.strip().splitlines()[0].strip() if resp.text else ""
            return redact_proxy_secrets(txt)[:64]
        except Exception:
            return ""

    @staticmethod
    def _is_item_resumable_across_reconnect(item: DownloadItem) -> bool:
        if item.status == "extracting" or item.is_live:
            return False
        if item.engine in ("ytdlp", "webkit", "ftp", "data"):
            return False
        if item.engine == "torrent":
            return True
        return bool(item.supports_range)

    @staticmethod
    def _kill_process_tree(proc: subprocess.Popen[bytes]) -> None:
        """Terminate a child process tree cleanly on Windows (`taskkill /F /T /PID`) and POSIX (`killpg`)."""
        try:
            if proc.poll() is None:
                if os.name == "nt":
                    try:
                        subprocess.run(
                            ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                            stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            timeout=3.0,
                            check=False,
                            creationflags=_WIN_CREATE_NO_WINDOW,
                        )
                    except Exception:
                        pass
                    if proc.poll() is None:
                        try:
                            proc.kill()
                        except Exception:
                            pass
                    try:
                        proc.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        pass
                else:
                    killpg_fn = getattr(os, "killpg", None)
                    sigkill = getattr(signal, "SIGKILL", signal.SIGTERM)
                    try:
                        if callable(killpg_fn):
                            killpg_fn(proc.pid, signal.SIGTERM)
                        else:
                            proc.terminate()
                    except Exception:
                        try:
                            proc.terminate()
                        except Exception:
                            pass
                    try:
                        proc.wait(timeout=1.0)
                    except subprocess.TimeoutExpired:
                        try:
                            if callable(killpg_fn):
                                killpg_fn(proc.pid, sigkill)
                            else:
                                proc.kill()
                        except Exception:
                            try:
                                proc.kill()
                            except Exception:
                                pass
                        try:
                            proc.wait(timeout=2.0)
                        except subprocess.TimeoutExpired:
                            pass
        except Exception:
            pass
        for stream in (proc.stdout, proc.stderr, proc.stdin):
            if stream is not None:
                try:
                    stream.close()
                except Exception:
                    pass

    def _try_safe_reconnect(
        self,
        *,
        trigger_download_id: str = "",
        host_key: str = "",
        should_stop: Callable[[], bool] | None = None,
        manual_test: bool = False,
        probe_url: str | None = None,
    ) -> dict[str, Any]:
        """Coordinate VPN / router reconnect safely without breaking active transfers.

        Concurrency contract:
        - Workers waiting for the reconnect lock register as `_reconnect_waiters` so the lock holder never waits
          for (or pauses) a sibling that is itself blocked on this lock (classic wait-for-all deadlock).
        - Lock acquisition and the reconnect subprocess are interruptible via pause/cancel/shutdown.
        - A waiter whose sibling already rotated the public IP successfully reuses that result instead of
          running the command again (and instead of being rejected by the 60s minimum interval).
        """
        user_stop = should_stop

        def stop_fn() -> bool:
            if self._stop_manager.is_set():
                return True
            return bool(user_stop()) if user_stop is not None else False

        entry_success_gen = self._reconnect_success_gen
        waiter_id = str(trigger_download_id or "")
        if waiter_id:
            with self._lock:
                self._reconnect_waiters.add(waiter_id)
        try:
            while not self._reconnect_lock.acquire(timeout=0.2):
                if stop_fn():
                    return {
                        "ok": False,
                        "old_ip": "",
                        "new_ip": "",
                        "message": "Reconnect cancelled",
                    }
        finally:
            if waiter_id:
                with self._lock:
                    self._reconnect_waiters.discard(waiter_id)
        try:
            if (
                not manual_test
                and self._reconnect_success_gen != entry_success_gen
                and self._last_reconnect_ok.get("ok")
            ):
                last = dict(self._last_reconnect_ok)
                return {
                    "ok": True,
                    "old_ip": str(last.get("old_ip") or ""),
                    "new_ip": str(last.get("new_ip") or ""),
                    "message": "Public IP was already rotated by a concurrent reconnect",
                }
            return self._try_safe_reconnect_locked(
                trigger_download_id=waiter_id,
                host_key=host_key,
                stop_fn=stop_fn,
                manual_test=manual_test,
                probe_url=probe_url,
            )
        finally:
            self._reconnect_lock.release()

    def _try_safe_reconnect_locked(
        self,
        *,
        trigger_download_id: str,
        host_key: str,
        stop_fn: Callable[[], bool],
        manual_test: bool,
        probe_url: str | None,
    ) -> dict[str, Any]:
        cmd = str(getattr(self.settings, "reconnect_command", "") or "").strip()
        if not cmd:
            return {
                "ok": False,
                "old_ip": "",
                "new_ip": "",
                "message": "No reconnect command configured",
            }
        if not manual_test and (
            not bool(getattr(self.settings, "reconnect_enabled", False))
            or str(getattr(self.settings, "proxy_mode", "off") or "off").strip().lower() == "always_proxy"
        ):
            return {
                "ok": False,
                "old_ip": "",
                "new_ip": "",
                "message": (
                    "Reconnect skipped in Always Proxy mode"
                    if str(getattr(self.settings, "proxy_mode", "off") or "off").strip().lower() == "always_proxy"
                    else "Reconnect fallback is disabled"
                ),
            }

        if manual_test:
            with self._lock:
                busy = any(
                    it.status in ("downloading", "extracting")
                    or (
                        did in self._active_threads
                        and self._active_threads[did].is_alive()
                        and it.status != "seeding"
                    )
                    for did, it in self._items.items()
                )
            if busy:
                return {
                    "ok": False,
                    "old_ip": "",
                    "new_ip": "",
                    "message": "Cannot test reconnect while downloads or extractions are active",
                }

        now_mono = time.monotonic()
        if (
            not manual_test
            and self._last_auto_reconnect_mono > 0.0
            and (now_mono - self._last_auto_reconnect_mono) < RECONNECT_MIN_INTERVAL_SECONDS
        ):
            return {
                "ok": False,
                "old_ip": "",
                "new_ip": "",
                "message": "Reconnect skipped (minimum 60s interval between automatic reconnects)",
            }

        temporarily_paused: list[str] = []
        self._reconnect_pending = True
        try:
            if not manual_test:
                wait_all = bool(getattr(self.settings, "reconnect_wait_for_active", True))
                while not stop_fn():
                    non_resumable_ids: list[str] = []
                    resumable_ids: list[str] = []
                    with self._lock:
                        waiters = set(self._reconnect_waiters)
                        for did, it in self._items.items():
                            # Never wait for (or pause) a sibling worker that is itself blocked on this lock!
                            if did == trigger_download_id or did in waiters:
                                continue
                            is_live_worker = (
                                did in self._active_threads
                                and self._active_threads[did].is_alive()
                                and it.status != "seeding"
                            )
                            if it.status not in ("downloading", "extracting") and not is_live_worker:
                                continue
                            if self._is_item_resumable_across_reconnect(it):
                                resumable_ids.append(did)
                            else:
                                non_resumable_ids.append(did)

                    if wait_all:
                        if not non_resumable_ids and not resumable_ids:
                            break
                        time.sleep(0.1)
                        continue

                    if non_resumable_ids:
                        time.sleep(0.1)
                        continue

                    if resumable_ids:
                        for rid in resumable_ids:
                            if rid not in temporarily_paused:
                                temporarily_paused.append(rid)
                            self.pause(rid)
                        unwind_deadline = time.monotonic() + 3.0
                        while time.monotonic() < unwind_deadline and not stop_fn():
                            with self._lock:
                                still_running = any(
                                    (t := self._active_threads.get(rid)) is not None and t.is_alive()
                                    for rid in resumable_ids
                                )
                            if not still_running:
                                break
                            time.sleep(0.05)
                    break

                if stop_fn():
                    return {
                        "ok": False,
                        "old_ip": "",
                        "new_ip": "",
                        "message": "Reconnect cancelled",
                    }

            old_ip = self._probe_direct_ip(probe_url=probe_url)
            if not manual_test:
                self._last_auto_reconnect_mono = time.monotonic()
            if stop_fn():
                return {
                    "ok": False,
                    "old_ip": old_ip,
                    "new_ip": "",
                    "message": "Reconnect cancelled",
                }

            # On Windows, pass a raw command string so subprocess.list2cmdline does not backslash-escape
            # inner quotes (cmd.exe /d /s /c strips only the outer quote pair and executes cmd verbatim).
            reconnect_argv: str | list[str] = (
                f'cmd.exe /d /s /c "{cmd}"'
                if os.name == "nt"
                else ["/bin/sh", "-c", cmd]
            )
            proc = subprocess.Popen(
                reconnect_argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                **_popen_session_kwargs(),
            )
            self._reconnect_proc = proc
            out_b: bytes = b""
            err_b: bytes = b""
            cancelled = False
            timed_out = False
            cmd_deadline = time.monotonic() + 60.0
            try:
                while True:
                    try:
                        out_b, err_b = proc.communicate(timeout=0.25)
                        break
                    except subprocess.TimeoutExpired:
                        # Pause/cancel/shutdown must interrupt a hung VPN/router script within ~250ms
                        if stop_fn():
                            cancelled = True
                            break
                        if time.monotonic() >= cmd_deadline:
                            timed_out = True
                            break
            finally:
                if cancelled or timed_out:
                    self._kill_process_tree(proc)
                if self._reconnect_proc is proc:
                    self._reconnect_proc = None

            if cancelled:
                return {
                    "ok": False,
                    "old_ip": old_ip,
                    "new_ip": "",
                    "message": "Reconnect cancelled",
                }
            if timed_out:
                return {
                    "ok": False,
                    "old_ip": old_ip,
                    "new_ip": "",
                    "message": "Reconnect command timed out after 60s",
                }

            if proc.returncode != 0:
                raw_tail = (err_b or out_b or b"").decode("utf-8", errors="replace").strip()
                clean_tail = self._redact_err(raw_tail)[:200]
                detail = f": {clean_tail}" if clean_tail else ""
                return {
                    "ok": False,
                    "old_ip": old_ip,
                    "new_ip": "",
                    "message": f"Reconnect command exited with code {proc.returncode}{detail}",
                }

            new_ip = ""
            polls = max(1, int(self._reconnect_poll_attempts))
            for p_idx in range(polls):
                if stop_fn():
                    break
                cand_ip = self._probe_direct_ip(probe_url=probe_url)
                if cand_ip:
                    new_ip = cand_ip
                    if new_ip != old_ip:
                        break
                if p_idx + 1 < polls:
                    self._sleep_interruptible(float(self._reconnect_poll_interval), stop_fn)

            if new_ip and new_ip != old_ip:
                # Clear 'direct' cooldowns on IP-scoped hosts and wake any quota-paused sibling transfers
                cleared_hosts: set[str] = set()
                for rc in self.db.get_all_host_route_cooldowns():
                    if rc["route_id"] == "direct" and is_ip_scoped_quota_host(str(rc["host_key"])):
                        cleared_hosts.add(str(rc["host_key"]))
                if host_key and is_ip_scoped_quota_host(host_key):
                    cleared_hosts.add(host_key)
                for ch_hk in cleared_hosts:
                    self.quotas.clear_cooldown(ch_hk, route_id="direct")

                woken: list[DownloadItem] = []
                with self._lock:
                    for did, it in self._items.items():
                        if (
                            did != trigger_download_id
                            and it.status == "paused"
                            and it.quota_reset_at > 0.0
                            and it.host_key in cleared_hosts
                        ):
                            it.status = "queued"
                            it.quota_reset_at = 0.0
                            it.error = ""
                            woken.append(it)
                    if woken:
                        self.db.upsert_downloads_batch(woken)

                msg = f"Reconnected successfully ({old_ip or 'offline'} -> {new_ip})"
                result_ok = {
                    "ok": True,
                    "old_ip": old_ip,
                    "new_ip": new_ip,
                    "message": msg,
                }
                if not manual_test:
                    self._last_reconnect_ok = dict(result_ok)
                    self._reconnect_success_gen += 1
                if self._on_toast:
                    try:
                        self._on_toast("IP Reconnected", msg, "success")
                    except Exception:
                        pass
                return result_ok

            fail_msg = (
                f"Public IP did not change after reconnect ({new_ip})"
                if new_ip
                else "Could not verify new public IP after reconnect"
            )
            return {
                "ok": False,
                "old_ip": old_ip,
                "new_ip": new_ip,
                "message": fail_msg,
            }
        finally:
            self._reconnect_pending = False
            if temporarily_paused:
                resumed_items: list[DownloadItem] = []
                with self._lock:
                    for pid in temporarily_paused:
                        it_p = self._items.get(pid)
                        if it_p is not None and it_p.status == "paused":
                            it_p.status = "queued"
                            resumed_items.append(it_p)
                    if resumed_items:
                        self.db.upsert_downloads_batch(resumed_items)
            self._emit_update(force=True)

    def test_reconnect(self, *, probe_url: str | None = None) -> dict[str, Any]:
        """Run a safe interactive test of the configured reconnect command when idle."""
        return self._try_safe_reconnect(manual_test=True, probe_url=probe_url)

    def _scheduler_loop(self) -> None:
        last_sample = time.monotonic()
        last_quota_recheck = 0.0
        last_ds_prewarm = time.monotonic()
        startup_prewarm_pending = bool(self._items)
        last_proxy_gen = self.proxies.state_generation()
        while not self._stop_manager.is_set():
            started_any = False
            reconciled_any = False
            has_active = False
            graph_draining = False
            try:
                now_pre_mono = time.monotonic()
                if startup_prewarm_pending or (now_pre_mono - last_ds_prewarm) >= 1.0:
                    startup_prewarm_pending = False
                    last_ds_prewarm = now_pre_mono
                    self._prewarm_dual_stack_for_paused()
                with self._lock:
                    finished = [did for did, t in self._active_threads.items() if not t.is_alive()]
                    for did in finished:
                        self._active_threads.pop(did, None)
                        self._pause_flags.pop(did, None)
                        self._cancel_flags.pop(did, None)

                    # Reconcile proxy route changes/quarantine expiries and auto-resume eligible quota-paused items
                    now_wall = time.time()
                    now_mono = time.monotonic()
                    cur_proxy_gen = self.proxies.state_generation(now=now_wall)
                    proxy_gen_changed = cur_proxy_gen != last_proxy_gen
                    if proxy_gen_changed:
                        last_proxy_gen = cur_proxy_gen

                    has_expired_timer = any(
                        it.status == "paused" and 0.0 < it.quota_reset_at <= now_wall
                        for it in self._items.values()
                    )
                    has_any_quota_paused = has_expired_timer or any(
                        it.status == "paused" and it.quota_reset_at > 0.0
                        for it in self._items.values()
                    )
                    if proxy_gen_changed or has_expired_timer or (
                        has_any_quota_paused and (now_mono - last_quota_recheck) >= 1.0
                    ):
                        last_quota_recheck = now_mono
                        changed_q = self._reconcile_proxy_routes_locked(
                            now_wall=now_wall,
                            reconcile_routes=proxy_gen_changed,
                        )
                        if changed_q:
                            reconciled_any = True
                            if any(it.status == "queued" for it in changed_q):
                                started_any = True

                    # Count only active downloads (not seeding torrents or post-download extractions) against slots
                    active_count = sum(
                        1
                        for did in self._active_threads
                        if (it_a := self._items.get(did)) is not None and it_a.status not in ("seeding", "extracting")
                    )
                    slots = max(0, self.settings.max_concurrent - active_count)
                    if slots > 0 and not self._reconnect_pending:
                        queued = sorted(
                            (
                                i
                                for i in self._items.values()
                                if i.status == "queued"
                                and i.id not in self._active_threads
                                and not (i.host_key and self._earliest_item_cooldown(i) > 0.0)
                            ),
                            key=lambda x: (-x.priority, x.created_at),
                        )
                        started_items: list[DownloadItem] = []
                        for item in queued[:slots]:
                            pause_ev = threading.Event()
                            cancel_ev = threading.Event()
                            self._pause_flags[item.id] = pause_ev
                            self._cancel_flags[item.id] = cancel_ev
                            item.status = "downloading"
                            item.error = ""
                            item.quota_reset_at = 0.0
                            started_items.append(item)
                            worker = threading.Thread(
                                target=self._run_worker,
                                args=(item.id, pause_ev, cancel_ev),
                                name=f"aether-dl-{item.id}",
                                daemon=True,
                            )
                            self._active_threads[item.id] = worker
                            worker.start()
                            started_any = True
                        if started_items:
                            self.db.upsert_downloads_batch(started_items)

                    now = time.monotonic()
                    if now - last_sample >= 0.5:
                        last_sample = now
                        # Decay stalled transfer speeds to 0 after 2.5s without progress
                        for did, item in self._items.items():
                            if (
                                item.status == "downloading"
                                and item.engine in ("http", "mega", "ftp", "ytdlp", "webkit")
                                and item.speed_bps > 0.0
                            ):
                                last_p = self._last_progress_ts.get(did, 0.0)
                                if last_p > 0.0 and (now - last_p) >= 2.5:
                                    item.speed_bps = 0.0
                                    item.eta_seconds = 0
                        total_speed = sum(
                            i.speed_bps
                            for i in self._items.values()
                            if i.status == "downloading"
                        )
                        if total_speed > self._peak_speed_bps:
                            self._peak_speed_bps = total_speed
                        self._speed_history.append(total_speed)
                        if len(self._speed_history) > 60:
                            self._speed_history.pop(0)
                        has_active = any(
                            i.status in ("downloading", "extracting", "seeding")
                            for i in self._items.values()
                        )
                        graph_draining = any(v > 0.0 for v in self._speed_history)

                if started_any or reconciled_any or has_active or graph_draining:
                    self._emit_update(force=started_any or reconciled_any)
            except Exception:
                # Never allow a transient SQLite/runtime error to kill the scheduler thread
                pass
            time.sleep(0.25)

    @staticmethod
    def _is_target_addr_family_error(exc: BaseException) -> bool:
        cur: BaseException | None = exc
        visited: set[int] = set()
        while cur is not None and id(cur) not in visited:
            visited.add(id(cur))
            if isinstance(cur, socket.gaierror):
                return True
            cur = cur.__cause__ or cur.__context__
        msg_low = str(exc or "").lower()
        return any(
            marker in msg_low
            for marker in (
                "address family for hostname not supported",
                "address family not supported",
                "no address associated with hostname",
                "name or service not known",
                "nodename nor servname provided",
                "getaddrinfo failed",
                "no data record of requested type",
            )
        )

    @staticmethod
    def _is_proxy_transport_error(exc: Exception, *, made_progress: bool) -> bool:
        if isinstance(exc, httpx.ProxyError):
            return True
        if made_progress:
            return False
        if isinstance(exc, (httpx.ConnectError, httpx.ConnectTimeout)):
            return True
        msg_low = str(exc or "").lower()
        return any(
            marker in msg_low
            for marker in (
                "proxyerror",
                "407 proxy",
                "proxy authentication",
                "unable to connect to proxy",
                "socks5",
                "socks",
                "connection refused",
                "[errno 111]",
                "connect timeout",
                "network error:",
            )
        )

    def _call_resolve_file_host(
        self,
        target_url: str,
        *,
        cookie_jar: Any,
        proxy_url: str | None,
        local_address: str | None = None,
        fallback_host_key: str = "",
    ) -> list[Any] | None:
        bypass_debrid = bool(getattr(self.settings, "proxy_bypass_debrid", True))
        extra_deb_kw: dict[str, Any] = {} if bypass_debrid else {"proxy_bypass_debrid": False}
        if local_address:
            extra_deb_kw["local_address"] = local_address
        try:
            try:
                return resolve_file_host(
                    target_url,
                    debrid_provider=self.settings.debrid_provider,
                    debrid_api_key=self.settings.debrid_api_key,
                    cookies=cookie_jar,
                    proxy_url=proxy_url,
                    raise_on_cooldown=True,
                    **extra_deb_kw,
                )
            except TypeError as texc:
                if "unexpected keyword argument" not in str(texc):
                    raise
                if extra_deb_kw and ("proxy_bypass_debrid" in str(texc) or "local_address" in str(texc)):
                    try:
                        return resolve_file_host(
                            target_url,
                            debrid_provider=self.settings.debrid_provider,
                            debrid_api_key=self.settings.debrid_api_key,
                            cookies=cookie_jar,
                            proxy_url=proxy_url,
                            raise_on_cooldown=True,
                        )
                    except TypeError as texc2:
                        if "unexpected keyword argument" not in str(texc2):
                            raise
                return resolve_file_host(
                    target_url,
                    debrid_provider=self.settings.debrid_provider,
                    debrid_api_key=self.settings.debrid_api_key,
                    cookies=cookie_jar,
                )
        except HostCooldownDetected as hcd:
            hk = hcd.host_key or fallback_host_key or host_key_from_url(target_url) or "http"
            raise _QuotaCooldownError(hcd.wait_seconds, hk, hcd.message, exact=hcd.exact) from hcd

    def _pause_item_on_quota(
        self,
        download_id: str,
        pause_ev: threading.Event,
        cancel_ev: threading.Event,
        q_hk: str,
        reset_ts: float,
        clean_msg: str,
        raw_url: str,
        is_debrid_item: bool,
    ) -> None:
        cand_ids = self.proxies.candidate_route_ids(
            self.settings,
            q_hk,
            url=raw_url,
            is_debrid=is_debrid_item,
        )
        earliest_ts = self.quotas.get_earliest_cooldown(q_hk, cand_ids) or reset_ts
        with self._lock:
            item = self._items.get(download_id)
            if item and not cancel_ev.is_set() and self._pause_flags.get(download_id) is pause_ev:
                item.status = "paused"
                item.speed_bps = 0.0
                item.upload_bps = 0.0
                item.eta_seconds = 0
                item.quota_reset_at = earliest_ts
                if q_hk and not item.host_key:
                    item.host_key = q_hk
                item.error = clean_msg[:300]
                self.db.upsert_download(item)
                if self._on_notify and self.settings.notifications:
                    self._on_notify("Host Quota Reached", f"{item.filename}: {item.error}")
        self._emit_update(force=True)

    def _run_worker(
        self,
        download_id: str,
        pause_ev: threading.Event,
        cancel_ev: threading.Event,
    ) -> None:
        with self._lock:
            item = self._items.get(download_id)
            if not item:
                return
            engine = item.engine
            raw_url = item.url
            initial_route_id = str(item.route_id or "direct").strip() or "direct"
            worker_save_dir = str(item.save_dir or "")

        # Auto-detect protocol if legacy row had engine='http'
        low_url = raw_url.lower()
        if low_url.startswith("data:"):
            engine = "data"
        elif low_url.startswith(("ftp://", "ftps://")):
            engine = "ftp"
        elif low_url.startswith("magnet:"):
            engine = "torrent"

        def worker_should_stop() -> bool:
            return pause_ev.is_set() or cancel_ev.is_set() or self._stop_manager.is_set()

        supports_proxy_routing = engine in ("mega", "ytdlp") or engine not in ("data", "ftp", "torrent")
        tried_routes: set[str] = set()
        rotating_earliest_cooldown: dict[tuple[str, str], tuple[float, float, bool, str]] = {}
        route_hops = 0
        reconnect_attempts = 0
        last_quota_state: tuple[_QuotaCooldownError, str, float, str] | None = None
        current_route = RouteSpec.direct()
        final_path: Path | None = None

        try:
            if not supports_proxy_routing:
                with self._lock:
                    it_d = self._items.get(download_id)
                    if it_d and (it_d.route_id != "direct" or it_d.route_label != ""):
                        it_d.route_id = "direct"
                        it_d.route_label = ""
                        self.db.upsert_download(it_d)
                if engine == "data":
                    final_path = self._download_data_uri(download_id, pause_ev, cancel_ev)
                elif engine == "ftp":
                    final_path = self._download_ftp(download_id, pause_ev, cancel_ev)
                else:
                    final_path = self._download_torrent(download_id, pause_ev, cancel_ev)
            else:
                while True:
                    if cancel_ev.is_set():
                        raise _DownloadCancelled()
                    if pause_ev.is_set() or self._stop_manager.is_set():
                        raise _DownloadPaused()

                    with self._lock:
                        it_cur = self._items.get(download_id)
                        if not it_cur:
                            return
                        is_debrid_item = self._is_debrid_item(it_cur)
                        is_captured = it_cur.quality_label == "Captured"
                        eff_hk = (
                            ""
                            if is_debrid_item
                            else (
                                it_cur.host_key
                                or host_key_from_url(it_cur.url)
                                or host_key_from_url(it_cur.resolved_url or "")
                            )
                        )
                        bytes_before = int(it_cur.downloaded_bytes or 0)
                        cur_fname = it_cur.filename
                        cur_target_url = self._target_url_for_item(it_cur)

                    sticky_pref = route_hops == 0 and is_captured
                    pref_rid = (
                        initial_route_id
                        if (route_hops == 0 and (is_captured or initial_route_id != "direct"))
                        else ""
                    )
                    prev_route_id = current_route.route_id
                    try:
                        current_route = self.proxies.select_route(
                            self.settings,
                            host_key=eff_hk,
                            url=raw_url,
                            target_url=cur_target_url,
                            is_debrid=is_debrid_item,
                            exclude_routes=tried_routes,
                            preferred_route_id=pref_rid,
                            allow_direct_fallback=(False if "direct" in tried_routes else None),
                            sticky_preferred=sticky_pref,
                        )
                    except NoHealthyProxyError as nhp_exc:
                        if last_quota_state is not None:
                            _lq_exc, lq_hk, lq_reset, lq_msg = last_quota_state
                            self._pause_item_on_quota(
                                download_id,
                                pause_ev,
                                cancel_ev,
                                lq_hk,
                                lq_reset,
                                lq_msg,
                                raw_url,
                                is_debrid_item,
                            )
                            return
                        if eff_hk:
                            cands = self.proxies.candidate_route_ids(
                                self.settings,
                                eff_hk,
                                url=raw_url,
                                target_url=cur_target_url,
                                is_debrid=is_debrid_item,
                            )
                            if cands:
                                earliest_cd = self.quotas.get_earliest_cooldown(eff_hk, cands)
                                if earliest_cd > time.time():
                                    self._pause_item_on_quota(
                                        download_id,
                                        pause_ev,
                                        cancel_ev,
                                        eff_hk,
                                        earliest_cd,
                                        self._redact_err(nhp_exc),
                                        raw_url,
                                        is_debrid_item,
                                    )
                                    return
                        raise
                    new_label = "" if current_route.route_id == "direct" else current_route.label

                    route_changed = False
                    with self._lock:
                        it_upd = self._items.get(download_id)
                        if it_upd and (it_upd.route_id != current_route.route_id or it_upd.route_label != new_label):
                            it_upd.route_id = current_route.route_id
                            it_upd.route_label = new_label
                            self.db.upsert_download(it_upd)
                            route_changed = True
                    if route_changed:
                        self._emit_update(force=True)
                    if route_hops > 0 and current_route.route_id != prev_route_id and self._on_toast:
                        disp_target = new_label or (
                            "Direct connection" if current_route.is_direct else current_route.redacted_url
                        )
                        try:
                            self._on_toast(
                                "Switched Network Route",
                                f"{cur_fname}: continuing via {self._redact_err(disp_target, current_route.password)}",
                                "info",
                            )
                        except Exception:
                            pass

                    try:
                        p_kw: dict[str, Any] = {}
                        if current_route.proxy_url is not None:
                            p_kw["proxy_url"] = current_route.proxy_url
                        if getattr(current_route, "local_address", ""):
                            p_kw["local_address"] = current_route.local_address
                        if engine == "mega":
                            try:
                                final_path = self._download_mega(
                                    download_id,
                                    pause_ev,
                                    cancel_ev,
                                    **p_kw,
                                )
                            except TypeError as texc:
                                if not p_kw or "unexpected keyword argument" not in str(texc):
                                    raise
                                final_path = self._download_mega(download_id, pause_ev, cancel_ev)
                        elif engine == "ytdlp" and yt_dlp is not None:
                            try:
                                final_path = self._download_ytdlp(
                                    download_id,
                                    pause_ev,
                                    cancel_ev,
                                    **p_kw,
                                )
                            except TypeError as texc:
                                if not p_kw or "unexpected keyword argument" not in str(texc):
                                    raise
                                final_path = self._download_ytdlp(download_id, pause_ev, cancel_ev)
                        else:
                            try:
                                try:
                                    final_path = self._download_http(
                                        download_id,
                                        pause_ev,
                                        cancel_ev,
                                        **p_kw,
                                    )
                                except TypeError as texc:
                                    if not p_kw or "unexpected keyword argument" not in str(texc):
                                        raise
                                    final_path = self._download_http(download_id, pause_ev, cancel_ev)
                            except _PermanentHttpError as pexc:
                                if engine == "webkit":
                                    raise RuntimeError(
                                        "Temporary browser download link expired — click 'Verify in App' to re-capture."
                                    ) from pexc
                                raise

                        if current_route.route_id != "direct":
                            self.proxies.report_route_success(current_route.route_id)
                        break

                    except (_DownloadCancelled, _DownloadPaused, _InsufficientDiskSpaceError):
                        raise

                    except _QuotaCooldownError as qexc:
                        q_hk = (qexc.host_key or eff_hk or host_key_from_url(raw_url) or "http").strip().lower()
                        clean_qmsg = self._redact_err(qexc, current_route.password)
                        reset_ts = self.quotas.set_cooldown(
                            q_hk,
                            qexc.wait_seconds,
                            reason=clean_qmsg,
                            exact=qexc.exact,
                            route_id=current_route.route_id,
                        )
                        last_quota_state = (qexc, q_hk, reset_ts, clean_qmsg)
                        tried_routes.add(current_route.route_id)
                        route_hops += 1

                        base_pid = base_proxy_id(current_route.route_id)
                        is_rot_circuit = not current_route.is_direct and "#" in current_route.route_id
                        if not current_route.is_direct and not is_rot_circuit:
                            tried_routes.add(base_pid)
                        elif is_rot_circuit:
                            prev_rot = rotating_earliest_cooldown.get((q_hk, base_pid))
                            if prev_rot is None or reset_ts < prev_rot[0]:
                                rotating_earliest_cooldown[(q_hk, base_pid)] = (
                                    reset_ts,
                                    float(qexc.wait_seconds),
                                    bool(qexc.exact),
                                    clean_qmsg,
                                )
                            rot_attempts = sum(
                                1 for r in tried_routes if r == base_pid or r.startswith(f"{base_pid}#")
                            )
                            max_rot = max(1, int(getattr(self.proxies, "max_rotating_attempts_per_proxy", 4) or 4))
                            if rot_attempts >= max_rot or route_hops > MAX_ROUTE_FAILOVER_HOPS:
                                tried_routes.add(base_pid)
                                min_reset, min_wait, min_exact, min_msg = rotating_earliest_cooldown[(q_hk, base_pid)]
                                rem_wait = max(5.0, min(min_wait, max(5.0, min_reset - time.time())))
                                base_reset_ts = self.quotas.set_cooldown(
                                    q_hk,
                                    rem_wait,
                                    reason=min_msg,
                                    exact=min_exact,
                                    route_id=base_pid,
                                )
                                reset_ts = base_reset_ts
                                last_quota_state = (qexc, q_hk, base_reset_ts, min_msg)

                        if worker_should_stop():
                            raise _DownloadPaused()

                        non_ip_locked = (q_hk in ("mega", "pixeldrain")) or (engine == "mega")
                        post_hop_target_url = (
                            ""
                            if (not non_ip_locked and not is_captured and (is_file_host(raw_url) or is_debrid_item))
                            else cur_target_url
                        )
                        can_hop = route_hops <= MAX_ROUTE_FAILOVER_HOPS and self.proxies.has_alternate_route(
                            self.settings,
                            q_hk,
                            tried_routes,
                            url=raw_url,
                            target_url=post_hop_target_url,
                            is_debrid=is_debrid_item,
                        )
                        if not can_hop and is_rot_circuit and base_pid not in tried_routes:
                            tried_routes.add(base_pid)
                            min_reset, min_wait, min_exact, min_msg = rotating_earliest_cooldown[(q_hk, base_pid)]
                            rem_wait = max(5.0, min(min_wait, max(5.0, min_reset - time.time())))
                            base_reset_ts = self.quotas.set_cooldown(
                                q_hk,
                                rem_wait,
                                reason=min_msg,
                                exact=min_exact,
                                route_id=base_pid,
                            )
                            reset_ts = base_reset_ts
                            last_quota_state = (qexc, q_hk, base_reset_ts, min_msg)

                        if can_hop:
                            # Prepare item state for seamless failover to next route
                            if not non_ip_locked:
                                stale_part: Path | None = None
                                with self._lock:
                                    it_rot = self._items.get(download_id)
                                    if it_rot is not None:
                                        if it_rot.resolved_url and not it_rot.resolved_url.startswith(("mega-node://", "torrent-")):
                                            it_rot.etag = ""
                                            it_rot.last_modified = ""
                                            if it_rot.quality_label != "Captured" and (
                                                is_file_host(raw_url) or is_debrid_item
                                            ):
                                                it_rot.resolved_url = ""
                                        if it_rot.chunks:
                                            it_rot.supports_range = True
                                        if not it_rot.supports_range and not it_rot.chunks:
                                            stale_part = self._active_part_paths.get(download_id) or (
                                                Path(it_rot.save_dir) / f"{it_rot.filename}.aetherpart"
                                            )
                                            it_rot.downloaded_bytes = 0
                                            it_rot.chunks = []
                                        self.db.upsert_download(it_rot)
                                if stale_part is not None and stale_part.exists():
                                    try:
                                        _safe_unlink(stale_part)
                                    except OSError:
                                        pass
                            continue

                        # All proxy routes exhausted -> try Safe-Gated Reconnect if enabled, IP-scoped, & NOT always_proxy
                        cur_proxy_mode = str(getattr(self.settings, "proxy_mode", "off") or "off").strip().lower()
                        if (
                            reconnect_attempts < 1
                            and cur_proxy_mode != "always_proxy"
                            and bool(getattr(self.settings, "reconnect_enabled", False))
                            and bool(str(getattr(self.settings, "reconnect_command", "") or "").strip())
                            and is_ip_scoped_quota_host(q_hk, raw_url)
                        ):
                            reconnect_attempts += 1
                            rec_res = self._try_safe_reconnect(
                                trigger_download_id=download_id,
                                host_key=q_hk,
                                should_stop=worker_should_stop,
                            )
                            if worker_should_stop():
                                raise _DownloadPaused()
                            if rec_res.get("ok"):
                                inv_fn = getattr(self.proxies, "invalidate_local_ip_cache", None)
                                if callable(inv_fn):
                                    inv_fn()
                                for d_rid in ("direct", *DUAL_STACK_DIRECT_IDS):
                                    self.quotas.clear_cooldown(q_hk, route_id=d_rid)
                                    tried_routes.discard(d_rid)
                                non_ip_locked = (q_hk in ("mega", "pixeldrain")) or (engine == "mega")
                                if not non_ip_locked:
                                    stale_part_r: Path | None = None
                                    with self._lock:
                                        it_rc = self._items.get(download_id)
                                        if it_rc is not None:
                                            if it_rc.resolved_url and not it_rc.resolved_url.startswith(("mega-node://", "torrent-")):
                                                it_rc.etag = ""
                                                it_rc.last_modified = ""
                                                if it_rc.quality_label != "Captured" and (
                                                    is_file_host(raw_url) or is_debrid_item
                                                ):
                                                    it_rc.resolved_url = ""
                                            if it_rc.chunks:
                                                it_rc.supports_range = True
                                            if not it_rc.supports_range and not it_rc.chunks:
                                                stale_part_r = self._active_part_paths.get(download_id) or (
                                                    Path(it_rc.save_dir) / f"{it_rc.filename}.aetherpart"
                                                )
                                                it_rc.downloaded_bytes = 0
                                                it_rc.chunks = []
                                            self.db.upsert_download(it_rc)
                                    if stale_part_r is not None and stale_part_r.exists():
                                        try:
                                            _safe_unlink(stale_part_r)
                                        except OSError:
                                            pass
                                continue

                        self._pause_item_on_quota(
                            download_id,
                            pause_ev,
                            cancel_ev,
                            q_hk,
                            reset_ts,
                            clean_qmsg,
                            raw_url,
                            is_debrid_item,
                        )
                        return

                    except Exception as t_exc:
                        if worker_should_stop():
                            raise
                        with self._lock:
                            it_after = self._items.get(download_id)
                            bytes_now = int(it_after.downloaded_bytes or 0) if it_after else bytes_before
                        made_progress = bytes_now > bytes_before
                        if current_route.route_id != "direct" and self._is_proxy_transport_error(
                            t_exc, made_progress=made_progress
                        ):
                            is_ds_addr_err = (
                                current_route.route_id in DUAL_STACK_DIRECT_IDS
                                and self._is_target_addr_family_error(t_exc)
                            )
                            if not is_ds_addr_err:
                                self.proxies.report_route_failure(
                                    current_route.route_id,
                                    self._redact_err(t_exc, current_route.password),
                                )
                            base_pid = base_proxy_id(current_route.route_id)
                            tried_routes.add(current_route.route_id)
                            tried_routes.add(base_pid)
                            route_hops += 1

                            post_err_target_url = (
                                ""
                                if (not made_progress and not is_captured and is_file_host(raw_url))
                                else cur_target_url
                            )
                            has_proxy_alt = route_hops <= MAX_ROUTE_FAILOVER_HOPS and self.proxies.has_alternate_route(
                                self.settings,
                                eff_hk,
                                tried_routes,
                                url=raw_url,
                                target_url=post_err_target_url,
                                is_debrid=is_debrid_item,
                            )
                            cur_mode = str(getattr(self.settings, "proxy_mode", "off") or "off").strip().lower()
                            direct_untried_ok = (
                                cur_mode in ("off", "auto_rotate")
                                and "direct" not in tried_routes
                                and (not eff_hk or self.quotas.get_active_cooldown(eff_hk, "direct") <= time.time())
                            )
                            if has_proxy_alt or (route_hops <= MAX_ROUTE_FAILOVER_HOPS and direct_untried_ok):
                                with self._lock:
                                    it_pf = self._items.get(download_id)
                                    if (
                                        it_pf is not None
                                        and not made_progress
                                        and it_pf.quality_label != "Captured"
                                        and is_file_host(raw_url)
                                        and it_pf.resolved_url
                                        and not it_pf.resolved_url.startswith(("mega-node://", "torrent-"))
                                    ):
                                        it_pf.resolved_url = ""
                                        self.db.upsert_download(it_pf)
                                continue

                            # If Direct earlier hit quota and the failover proxy was dead, pause on quota cleanly
                            if last_quota_state is not None:
                                _lq_exc, lq_hk, lq_reset, lq_msg = last_quota_state
                                self._pause_item_on_quota(
                                    download_id,
                                    pause_ev,
                                    cancel_ev,
                                    lq_hk,
                                    lq_reset,
                                    lq_msg,
                                    raw_url,
                                    is_debrid_item,
                                )
                                return
                        raise

            if cancel_ev.is_set():
                # remove(delete_file=True) may race the final .aetherpart -> target rename; never orphan the file
                self._discard_cancelled_output(download_id, final_path, worker_save_dir)
                return
            torrent_completed = engine == "torrent"
            if (pause_ev.is_set() or self._stop_manager.is_set()) and not torrent_completed:
                raise _DownloadPaused()

            # Optional archive auto-extraction (multi-part aware, atomic sibling claim, non-fatal if extraction fails)
            extract_warning = ""
            extract_targets: list[Path] = []
            extract_set_key = ""
            extracted_ok = False
            skip_extract_for_shutdown = self._stop_manager.is_set()
            with self._lock:
                self._downloaded_ready_ids.add(download_id)
                item = self._items.get(download_id)
                do_extract = bool(item and item.auto_extract) and not skip_extract_for_shutdown
                item_save_dir = item.save_dir if item else ""
                sibling_names_dir = (
                    {it.filename or "" for it in self._items.values() if it.save_dir == item_save_dir}
                    if do_extract
                    else set()
                )
                if do_extract and final_path and final_path.is_file() and _is_extractable_archive_name(final_path.name):
                    split_info = self._split_set_key_for_name(final_path.name, final_path.parent, sibling_names_dir)
                    if split_info is None:
                        set_k = str(final_path.resolve())
                        if set_k not in self._extracting_sets:
                            self._extracting_sets.add(set_k)
                            extract_set_key = set_k
                            extract_targets = [final_path]
                    else:
                        set_k = f"{final_path.parent.resolve()}::{split_info[0]}"
                        cand_v1 = self._find_ready_multipart_volume1(final_path, exclude_download_id=download_id)
                        if cand_v1 is not None and set_k not in self._extracting_sets:
                            self._extracting_sets.add(set_k)
                            extract_set_key = set_k
                            extract_targets = [cand_v1]
                elif do_extract and final_path and final_path.is_dir():
                    dir_targets = self._find_top_level_archives_in_dir(final_path)
                    if dir_targets:
                        set_k = f"dir::{final_path.resolve()}"
                        if set_k not in self._extracting_sets:
                            self._extracting_sets.add(set_k)
                            extract_set_key = set_k
                            extract_targets = dir_targets
                elif (
                    item
                    and not item.password_protected
                    and final_path
                    and final_path.is_file()
                    and _is_extractable_archive_name(final_path.name)
                ):
                    # Detect encryption on completed archives even when auto_extract=False
                    if detect_archive_file_encryption(final_path) is True:
                        item.password_protected = True
            if extract_targets:
                with self._lock:
                    item = self._items.get(download_id)
                    if item and self._pause_flags.get(download_id) is pause_ev:
                        item.status = "extracting"
                        item.speed_bps = 0.0
                        item.eta_seconds = 0
                        self.db.upsert_download(item)
                self._emit_update(force=True)
                try:
                    for ext_target in extract_targets:
                        if cancel_ev.is_set():
                            raise _DownloadCancelled()
                        if self._stop_manager.is_set():
                            return
                        if detect_archive_file_encryption(ext_target) is True:
                            with self._lock:
                                it_enc = self._items.get(download_id)
                                if it_enc and not it_enc.password_protected:
                                    it_enc.password_protected = True
                                    self.db.upsert_download(it_enc)
                        first_pwds = self._candidate_passwords_for(download_id)
                        try:
                            res_dir = extract_archive(
                                ext_target,
                                passwords=first_pwds,
                                register_proc=lambda p: self._register_extract_proc(p, download_id),
                                unregister_proc=lambda p: self._unregister_extract_proc(p, download_id),
                                cancel_check=lambda: cancel_ev.is_set() or self._stop_manager.is_set(),
                            )
                            if res_dir is not None:
                                extracted_ok = True
                        except _ArchivePasswordError:
                            retry_pwds = self._candidate_passwords_for(download_id)
                            if retry_pwds != first_pwds and retry_pwds:
                                res_dir = extract_archive(
                                    ext_target,
                                    passwords=retry_pwds,
                                    register_proc=lambda p: self._register_extract_proc(p, download_id),
                                    unregister_proc=lambda p: self._unregister_extract_proc(p, download_id),
                                    cancel_check=lambda: cancel_ev.is_set() or self._stop_manager.is_set(),
                                )
                                if res_dir is not None:
                                    extracted_ok = True
                            else:
                                raise
                except _DownloadCancelled:
                    if self._stop_manager.is_set():
                        # Leave status='extracting' in DB so next startup's _recover_interrupted warns honestly
                        return
                    raise
                except Exception as ext_exc:
                    if self._stop_manager.is_set():
                        # Leave status='extracting' in DB so next startup's _recover_interrupted warns honestly
                        return
                    if cancel_ev.is_set():
                        raise _DownloadCancelled() from ext_exc
                    if isinstance(ext_exc, _ArchivePasswordError):
                        with self._lock:
                            it_pw = self._items.get(download_id)
                            if it_pw:
                                it_pw.password_protected = True
                                self.db.upsert_download(it_pw)
                    extract_warning = f"Download saved, but extraction failed: {str(ext_exc)[:220]}"
                finally:
                    if extract_set_key:
                        with self._lock:
                            self._extracting_sets.discard(extract_set_key)

            if cancel_ev.is_set():
                raise _DownloadCancelled()

            with self._lock:
                item = self._items.get(download_id)
                if item and not cancel_ev.is_set() and self._pause_flags.get(download_id) is pause_ev:
                    item.status = "completed"
                    item.speed_bps = 0.0
                    item.upload_bps = 0.0
                    item.eta_seconds = 0
                    item.completed_at = time.time()
                    item.extra_headers = _scrub_cookie_header(item.extra_headers)
                    changed_done: list[DownloadItem] = []
                    if extracted_ok and not extract_warning:
                        item.error = ""
                        item.auto_extract = True
                        changed_done.extend(self._clear_sibling_archive_flags_locked(extract_set_key, exclude_id=download_id))
                    elif extract_warning:
                        item.error = extract_warning
                    if final_path and final_path.is_file():
                        actual_size = final_path.stat().st_size
                        item.total_bytes = actual_size
                        item.downloaded_bytes = actual_size
                        item.filename = final_path.name
                    elif final_path and final_path.exists():
                        item.filename = final_path.name
                        if item.total_bytes > 0:
                            item.downloaded_bytes = item.total_bytes
                    changed_done.append(item)
                    self.db.upsert_downloads_batch(changed_done)
                    if self._on_notify and self.settings.notifications:
                        self._on_notify(
                            "Download Completed",
                            f"{item.filename} is ready in {item.save_dir}",
                        )
            self._emit_update(force=True)

        except _DownloadPaused:
            with self._lock:
                item = self._items.get(download_id)
                if (
                    item
                    and not cancel_ev.is_set()
                    and self._pause_flags.get(download_id) is pause_ev
                    and item.status != "queued"
                ):
                    item.status = "paused"
                    item.speed_bps = 0.0
                    item.upload_bps = 0.0
                    item.eta_seconds = 0
                    self.db.upsert_download(item)
            self._emit_update(force=True)

        except _QuotaCooldownError as qexc:
            q_hk = (qexc.host_key or host_key_from_url(raw_url) or "http").strip().lower()
            clean_qmsg = self._redact_err(qexc, current_route.password)
            reset_ts = self.quotas.set_cooldown(
                q_hk,
                qexc.wait_seconds,
                reason=clean_qmsg,
                exact=qexc.exact,
                route_id=current_route.route_id,
            )
            self._pause_item_on_quota(
                download_id,
                pause_ev,
                cancel_ev,
                q_hk,
                reset_ts,
                clean_qmsg,
                raw_url,
                False,
            )

        except _DownloadCancelled:
            with self._lock:
                item = self._items.get(download_id)
                still_exists = item is not None
                tracked_parts: list[Path] = []
                for cand_tp in (
                    self._cancelled_parts.pop(download_id, None),
                    self._active_part_paths.pop(download_id, None),
                ):
                    if cand_tp is not None and cand_tp not in tracked_parts:
                        tracked_parts.append(cand_tp)
                tracked_yd_stems: list[tuple[Path, str]] = []
                for cand_ys in (
                    self._cancelled_ytdlp_stems.pop(download_id, None),
                    self._ytdlp_stems.pop(download_id, None),
                ):
                    if cand_ys is not None and cand_ys not in tracked_yd_stems:
                        tracked_yd_stems.append(cand_ys)
                if item is not None and item.status in ("downloading", "seeding") and self._pause_flags.get(download_id) is pause_ev:
                    item.status = "paused"
                    item.speed_bps = 0.0
                    item.upload_bps = 0.0
                    item.eta_seconds = 0
                    self.db.upsert_download(item)
            if not still_exists:
                # A Content-Disposition rename or postprocessor output may differ from initial item.filename: clean all
                self._discard_cancelled_output(download_id, final_path, worker_save_dir)
                for tracked_part in tracked_parts:
                    if tracked_part.exists():
                        try:
                            _safe_unlink(tracked_part)
                        except OSError:
                            pass
                for yd_dir, yd_stem in tracked_yd_stems:
                    try:
                        for p in yd_dir.iterdir():
                            if p.is_file() and p.name.startswith(f"{yd_stem}.") and (
                                p.name.endswith((".part", ".ytdl")) or ".f" in p.name[len(yd_stem) :]
                            ):
                                _safe_unlink(p)
                    except OSError:
                        pass
            self._record_zero_if_idle()
            self._emit_update(force=True)
            return

        except Exception as exc:
            with self._lock:
                item = self._items.get(download_id)
                if item and not cancel_ev.is_set() and self._pause_flags.get(download_id) is pause_ev:
                    if pause_ev.is_set() or self._stop_manager.is_set():
                        if item.status != "queued":
                            item.status = "paused"
                            item.speed_bps = 0.0
                            item.upload_bps = 0.0
                            item.eta_seconds = 0
                            self.db.upsert_download(item)
                    else:
                        item.status = "failed"
                        item.speed_bps = 0.0
                        item.upload_bps = 0.0
                        item.eta_seconds = 0
                        item.error = self._redact_err(exc, current_route.password)[:300]
                        self.db.upsert_download(item)
                        if self._on_notify and self.settings.notifications:
                            self._on_notify("Download Failed", f"{item.filename}: {item.error}")
            self._record_zero_if_idle()
            self._emit_update(force=True)
        finally:
            with self._lock:
                self._stop_seed_flags.pop(download_id, None)
                self._delete_on_cancel.discard(download_id)
                self._downloaded_ready_ids.discard(download_id)
                if self._pause_flags.get(download_id) is pause_ev:
                    self._active_part_paths.pop(download_id, None)
                    self._ytdlp_stems.pop(download_id, None)
                    self._last_progress_ts.pop(download_id, None)
            if engine == "torrent" and not self._stop_manager.is_set():
                # Complete any deferred BitTorrent backend switch now that this torrent stopped
                try:
                    self._sync_torrent_backend(exclude_id=download_id)
                except Exception:
                    pass
            self._record_zero_if_idle()

    def _discard_cancelled_output(self, download_id: str, final_path: Path | None, save_dir: str) -> None:
        """Delete a just-finished output file when the item was removed with delete_file=True mid-finalization."""
        with self._lock:
            del_req = download_id in self._delete_on_cancel
            still_exists = download_id in self._items
            if final_path is not None:
                fp_low = final_path.name.lower()
                fp_dir = str(final_path.parent)
                owned_by_other = any(
                    (it.filename or "").lower() == fp_low and str(Path(it.save_dir)) == fp_dir
                    for it in self._items.values()
                )
            else:
                owned_by_other = True
        if not del_req or still_exists or owned_by_other or final_path is None:
            return
        try:
            if not final_path.exists() or final_path.name in ("", ".", ".."):
                return
            root_res = Path(save_dir).resolve() if save_dir else final_path.parent.resolve()
            tgt_res = final_path.resolve()
            if tgt_res == root_res or not tgt_res.is_relative_to(root_res):
                return
            if final_path.is_dir():
                _safe_rmtree(final_path)
            else:
                _safe_unlink(final_path)
        except OSError:
            pass

    def _download_data_uri(
        self,
        download_id: str,
        pause_ev: threading.Event,
        cancel_ev: threading.Event,
    ) -> Path:
        with self._lock:
            item = self._items.get(download_id)
            if item is None or cancel_ev.is_set():
                raise _DownloadCancelled()
            url = item.url
            save_dir = Path(item.save_dir)
            reserved = self._reserved_filenames(save_dir, download_id)
            target_path = _unique_target_path(save_dir, item.filename, reserved=reserved)
            item.filename = target_path.name

        if cancel_ev.is_set():
            raise _DownloadCancelled()
        if pause_ev.is_set():
            raise _DownloadPaused()

        header, _, payload = url.partition(",")
        is_b64 = ";base64" in header.lower()
        raw = base64.b64decode(unquote(payload)) if is_b64 else unquote(payload).encode("utf-8")
        _ensure_disk_space(save_dir, len(raw))
        if cancel_ev.is_set():
            raise _DownloadCancelled()
        target_path.write_bytes(raw)
        with self._lock:
            it = self._items.get(download_id)
            if it is None or cancel_ev.is_set():
                try:
                    _safe_unlink(target_path)
                except OSError:
                    pass
                raise _DownloadCancelled()
            it.total_bytes = len(raw)
            it.downloaded_bytes = len(raw)
            self.db.upsert_download(it)
        return target_path

    def _download_mega(
        self,
        download_id: str,
        pause_ev: threading.Event,
        cancel_ev: threading.Event,
        *,
        proxy_url: str | None = None,
        local_address: str | None = None,
    ) -> Path:
        with self._lock:
            item = self._items.get(download_id)
            if item is None or cancel_ev.is_set():
                raise _DownloadCancelled()
            orig_url = item.url
            orig_filename = item.filename
            resolved_url = (item.resolved_url or "").strip()
            save_dir = Path(item.save_dir)
            save_dir.mkdir(parents=True, exist_ok=True)
            part_candidate = save_dir / f"{item.filename}.aetherpart"
            reserved = self._reserved_filenames(save_dir, download_id)
            can_resume = part_candidate.exists() and (bool(item.chunks) or item.downloaded_bytes > 0) and (
                item.filename.lower() not in reserved
            )
            if can_resume:
                target_path = save_dir / item.filename
                part_path = Path(f"{target_path}.aetherpart")
                if item.chunks:
                    # Crash/SIGKILL recovery of a preallocated parallel MEGA .aetherpart:
                    # truncate to contiguous completed prefix so resume never mistakes zero-filled extents for 100%!
                    keep_prefix = 0
                    for ch in sorted(item.chunks, key=lambda c: c.get("start", 0)):
                        if ch.get("start", 0) != keep_prefix:
                            break
                        cur = max(ch.get("start", 0), int(ch.get("current", 0)))
                        keep_prefix = cur
                        if cur <= int(ch.get("end", -1)):
                            break
                    try:
                        if part_path.exists():
                            keep_prefix = min(keep_prefix, part_path.stat().st_size)
                            if keep_prefix > 0:
                                os.truncate(part_path, keep_prefix)
                            else:
                                _safe_unlink(part_path)
                        else:
                            keep_prefix = 0
                    except OSError:
                        keep_prefix = 0
                    item.chunks = []
                    item.downloaded_bytes = keep_prefix
                    self.db.upsert_download(item)
            else:
                if item.filename.lower() not in reserved and part_candidate.exists():
                    try:
                        if part_candidate.stat().st_size == 0:
                            _safe_unlink(part_candidate)
                    except OSError:
                        pass
                target_path = _unique_target_path(save_dir, item.filename, reserved=reserved)
                item.filename = target_path.name
                item.chunks = []
                item.downloaded_bytes = 0
                self.db.upsert_download(item)
                part_path = Path(f"{target_path}.aetherpart")
            self._active_part_paths[download_id] = part_path
            if not item.host_key:
                item.host_key = "mega"
            desired_chunks = self.settings.chunks_per_download
            known_total = item.total_bytes

        def should_stop() -> bool:
            return pause_ev.is_set() or cancel_ev.is_set() or self._stop_manager.is_set()

        # Resolve initial node metadata if resolved_url is empty or still points to a mega.nz share webpage
        if not resolved_url or resolved_url == orig_url or parse_mega_url(resolved_url) is not None:
            try:
                try:
                    rm_kw = {"local_address": local_address} if local_address else {}
                    resolved_items = resolve_mega_url(
                        orig_url,
                        proxy_url=proxy_url,
                        raise_on_cooldown=True,
                        **rm_kw,
                    )
                except TypeError as texc:
                    if "unexpected keyword argument" not in str(texc):
                        raise
                    resolved_items = resolve_mega_url(orig_url)
            except MegaQuotaExceeded as exc:
                raise _QuotaCooldownError(exc.wait_seconds, "mega", str(exc), exact=True) from exc
            if not resolved_items:
                raise RuntimeError("Could not resolve MEGA download link")
            chosen = next((x for x in resolved_items if x.filename == target_path.name), resolved_items[0])
            if chosen.status == "error":
                raise RuntimeError(chosen.error or "MEGA link error")
            resolved_url = chosen.resolved_url
            if chosen.url:
                orig_url = chosen.url
            if chosen.size_bytes > 0 and known_total == 0:
                known_total = chosen.size_bytes
            with self._lock:
                it = self._items.get(download_id)
                if it:
                    if chosen.url:
                        it.url = chosen.url
                    it.resolved_url = resolved_url
                    if chosen.size_bytes > 0 and it.total_bytes == 0:
                        it.total_bytes = chosen.size_bytes
                    if (
                        not can_resume
                        and chosen.filename
                        and (
                            orig_filename == "MEGA File"
                            or "." not in orig_filename
                            or orig_filename.lower() in ("mega.nz", "mega.co.nz")
                        )
                    ):
                        res_now = self._reserved_filenames(save_dir, download_id)
                        new_tp = _unique_target_path(save_dir, chosen.filename, reserved=res_now)
                        target_path = new_tp
                        part_path = Path(f"{target_path}.aetherpart")
                        it.filename = target_path.name
                        it.category = infer_category(it.filename)
                        self._active_part_paths[download_id] = part_path
                    it.supports_range = True
                    self.db.upsert_download(it)

        meter = SpeedMeter()
        mega_cb_lock = threading.Lock()
        last_persist = [time.monotonic()]
        last_ui_tick = [0.0]
        last_quota_flush = [time.monotonic()]
        quota_buf = [0]
        last_written = [part_path.stat().st_size if part_path.exists() else 0]
        disk_checked = [False]
        enc_checked = [False]
        head_checked_in_mem = [False]

        def on_head_bytes(head: bytes, total_bytes: int) -> None:
            with mega_cb_lock:
                head_checked_in_mem[0] = True
                if not enc_checked[0] and len(head) >= 64:
                    res_enc = self._check_incoming_archive_bytes(download_id, head, total_bytes=total_bytes)
                    if res_enc is not None or len(head) >= 8192:
                        enc_checked[0] = True

        def _update_mega_progress(written: int, total_bytes: int, snap_chunks: list[dict[str, int]] | None = None) -> None:
            persist_snap: tuple[int, int, float, int, list[dict[str, int]] | None] | None = None
            should_emit = False
            quota_to_record = 0
            with mega_cb_lock:
                if not disk_checked[0] and total_bytes > 0:
                    disk_checked[0] = True
                    _ensure_disk_space(part_path.parent, total_bytes, already_allocated=_allocated_disk_bytes(part_path))
                # Parallel mode delivers real chunk-0 bytes via on_head_bytes; never read zero-filled prealloc offset 0!
                if snap_chunks is None and not head_checked_in_mem[0] and not enc_checked[0] and written >= 64 and part_path.exists():
                    try:
                        with open(part_path, "rb") as _hfp:
                            _head = _hfp.read(8192)
                        res_enc = self._check_incoming_archive_bytes(download_id, _head, total_bytes=total_bytes)
                        if res_enc is not None or len(_head) >= 8192:
                            enc_checked[0] = True
                    except OSError:
                        pass
                # When truncating to contiguous prefix on pause/downshift/509, snap_chunks is [] (explicit reset)
                is_prefix_reset = snap_chunks is not None and len(snap_chunks) == 0
                if not is_prefix_reset and written < last_written[0]:
                    written = last_written[0]
                delta = max(0, written - last_written[0])
                last_written[0] = written
                now = time.monotonic()
                if delta > 0:
                    quota_buf[0] += delta
                    meter.record(delta, now)
                    if quota_buf[0] >= QUOTA_FLUSH_BYTES or (now - last_quota_flush[0]) >= 5.0:
                        quota_to_record = quota_buf[0]
                        quota_buf[0] = 0
                        last_quota_flush[0] = now
                force_tick = (total_bytes > 0 and written >= total_bytes) or snap_chunks is not None
                if force_tick or (now - last_ui_tick[0]) >= 0.1:
                    last_ui_tick[0] = now
                    bps = meter.sample(now)
                    eta = int((total_bytes - written) / bps) if (total_bytes > written and bps > 1) else 0
                    with self._lock:
                        self._last_progress_ts[download_id] = now
                        it = self._items.get(download_id)
                        if it and is_prefix_reset:
                            if it.status in ("downloading", "paused", "queued"):
                                it.downloaded_bytes = written
                                if total_bytes > 0:
                                    it.total_bytes = total_bytes
                                it.chunks = []
                                if it.status == "downloading":
                                    it.speed_bps = bps
                                    it.eta_seconds = eta
                                last_persist[0] = now
                                self.db.upsert_download(it)
                        elif it and it.status == "downloading":
                            chunks_became_active = bool(snap_chunks) and not it.chunks
                            it.downloaded_bytes = written
                            if total_bytes > 0:
                                it.total_bytes = total_bytes
                            it.speed_bps = bps
                            it.eta_seconds = eta
                            if snap_chunks is not None:
                                it.chunks = snap_chunks
                            if chunks_became_active or now - last_persist[0] >= 1.5:
                                last_persist[0] = now
                                persist_snap = (
                                    it.total_bytes,
                                    it.downloaded_bytes,
                                    it.speed_bps,
                                    it.eta_seconds,
                                    list(it.chunks) if it.chunks else [],
                                )
                    should_emit = True
            if quota_to_record > 0:
                self.quotas.record_transfer("mega", quota_to_record)
            if persist_snap is not None:
                self.db.update_download_progress(
                    download_id,
                    total_bytes=persist_snap[0],
                    downloaded_bytes=persist_snap[1],
                    speed_bps=persist_snap[2],
                    eta_seconds=persist_snap[3],
                    chunks=persist_snap[4],
                )
            if should_emit:
                self._emit_update()

        def on_chunk(written: int, total_bytes: int) -> None:
            _update_mega_progress(written, total_bytes, snap_chunks=None)

        def on_chunks_update(chunks_snap: list[dict[str, int]], written: int, total_bytes: int) -> None:
            _update_mega_progress(written, total_bytes, snap_chunks=chunks_snap)

        mega_ok = False
        try:
            mega_kwargs: dict[str, Any] = {
                "consume_rate": self._limiter.consume,
                "should_stop": should_stop,
                "on_chunk": on_chunk,
                "max_chunks": desired_chunks,
                "expected_size": known_total,
                "expected_filename": target_path.name,
                "on_head_bytes": on_head_bytes,
                "preallocate_fn": _fast_preallocate,
                "on_chunks_update": on_chunks_update,
            }
            try:
                sm_kw = {"local_address": local_address} if local_address else {}
                stream_mega_file(
                    orig_url,
                    resolved_url,
                    part_path,
                    proxy_url=proxy_url,
                    throttle=self._limiter,
                    **sm_kw,
                    **mega_kwargs,
                )
            except TypeError as texc:
                if "unexpected keyword argument" not in str(texc):
                    raise
                stream_mega_file(
                    orig_url,
                    resolved_url,
                    part_path,
                    **mega_kwargs,
                )
            mega_ok = True
        except MegaQuotaExceeded as exc:
            raise _QuotaCooldownError(exc.wait_seconds, "mega", str(exc), exact=True) from exc
        finally:
            if quota_buf[0] > 0:
                self.quotas.record_transfer("mega", quota_buf[0])
                quota_buf[0] = 0
            if not mega_ok or should_stop():
                with self._lock:
                    it_chk = self._items.get(download_id)
                    has_mc = bool(it_chk and it_chk.chunks)
                if not has_mc and part_path.exists():
                    try:
                        if part_path.stat().st_size == 0:
                            _safe_unlink(part_path)
                    except OSError:
                        pass

        if cancel_ev.is_set():
            raise _DownloadCancelled()
        if pause_ev.is_set() or self._stop_manager.is_set():
            raise _DownloadPaused()
        if part_path.exists():
            with self._lock:
                if cancel_ev.is_set() or download_id not in self._items:
                    raise _DownloadCancelled()
                if target_path.exists() and part_path.resolve() != target_path.resolve():
                    reserved = self._reserved_filenames(target_path.parent, download_id)
                    target_path = _unique_target_path(target_path.parent, target_path.name, reserved=reserved)
                    it_ren = self._items.get(download_id)
                    if it_ren:
                        it_ren.filename = target_path.name
            _safe_replace(part_path, target_path)
        return target_path

    def _download_torrent(
        self,
        download_id: str,
        pause_ev: threading.Event,
        cancel_ev: threading.Event,
    ) -> Path:
        if not has_torrent_engine():
            raise RuntimeError(
                "No BitTorrent engine found. Install libtorrent-rasterbar (python3-libtorrent), "
                "qbittorrent-nox, transmission-daemon, rtorrent (libtorrent-rakshasa), or aria2."
            )
        self._sync_torrent_backend(exclude_id=download_id)
        with self._backend_lock:
            rpc = self.torrent_rpc

        with self._lock:
            item = self._items.get(download_id)
            if item is None or cancel_ev.is_set():
                raise _DownloadCancelled()
            orig_url = item.url
            resolved_url = item.resolved_url or item.url
            save_dir = Path(item.save_dir)
            save_dir.mkdir(parents=True, exist_ok=True)
            gid = item.torrent_gid
            known_total = item.total_bytes
            known_done = item.downloaded_bytes
            prior_ul_bytes = max(0, int(item.uploaded_bytes or 0))
            prior_seed_secs = max(0.0, float(item.seeding_elapsed_secs or 0.0))
            stop_seed_ev = self._stop_seed_flags.setdefault(download_id, threading.Event())

        checked_disk_total = 0
        if known_total > 0:
            _ensure_disk_space(save_dir, known_total, already_allocated=known_done)
            checked_disk_total = known_total

        if cancel_ev.is_set():
            raise _DownloadCancelled()
        if pause_ev.is_set() or self._stop_manager.is_set():
            raise _DownloadPaused()

        rpc.ensure_running(
            dl_limit_kbps=self.settings.speed_limit_kbps,
            ul_limit_kbps=self.settings.torrent_upload_limit_kbps,
            seed_ratio=self.settings.torrent_seed_ratio,
            seed_time_mins=self.settings.torrent_seed_time_mins,
            max_peers=self.settings.torrent_max_peers,
            listen_port=self.settings.torrent_listen_port,
            enable_dht=self.settings.torrent_enable_dht,
            require_encryption=self.settings.torrent_require_encryption,
            sequential=self.settings.torrent_sequential,
        )

        if cancel_ev.is_set():
            raise _DownloadCancelled()
        if pause_ev.is_set() or self._stop_manager.is_set():
            raise _DownloadPaused()

        # Resume existing gid or enqueue magnet / torrent file/base64 into the active BitTorrent backend
        complete_resume_grace = 0
        resumed_existing_gid = False
        if gid:
            try:
                st = rpc.tell_status(gid)
                st_state = st.get("status")
                if st_state == "error":
                    try:
                        rpc.remove(gid)
                    except Exception:
                        pass
                    gid = ""
                elif st_state == "removed":
                    gid = ""
                elif st_state == "complete" and st.get("followedBy"):
                    gid = str(st["followedBy"][0])
                    with self._lock:
                        it = self._items.get(download_id)
                        if it:
                            it.torrent_gid = gid
                            self.db.upsert_download(it)
                    st = rpc.tell_status(gid)
                    st_state = st.get("status")
                if gid:
                    resumed_existing_gid = True
                if gid and st_state == "paused":
                    rpc.unpause(gid)
                elif gid and st_state == "complete":
                    # Paused seeding torrents may report 'complete' until unpaused if seed targets remain
                    target_ratio = float(self.settings.torrent_seed_ratio or 0.0)
                    target_mins = int(self.settings.torrent_seed_time_mins or 0)
                    ul_b = max(prior_ul_bytes, int(st.get("uploadLength") or 0))
                    tot_b = int(st.get("totalLength") or 0)
                    cur_ratio = (ul_b / tot_b) if tot_b > 0 else 0.0
                    if (target_ratio > 0.0 and cur_ratio < target_ratio) or (target_mins > 0 and prior_seed_secs < target_mins * 60.0):
                        rpc.unpause(gid)
                        complete_resume_grace = 3
            except Exception:
                gid = ""
                resumed_existing_gid = False

        if not gid:
            b64_data = load_torrent_b64_from_resolved(resolved_url)
            if b64_data:
                gid = rpc.add_torrent_b64(
                    b64_data,
                    str(save_dir),
                    sequential=self.settings.torrent_sequential,
                )
            elif (resolved_url or "").startswith("torrent-file://"):
                raise RuntimeError(
                    "Cached .torrent metadata file is missing from disk — please re-add the .torrent file."
                )
            else:
                magnet = orig_url if orig_url.lower().startswith("magnet:") else resolved_url
                gid = rpc.add_magnet(
                    magnet,
                    str(save_dir),
                    sequential=self.settings.torrent_sequential,
                )
            with self._lock:
                it = self._items.get(download_id)
                if it:
                    it.torrent_gid = gid
                    self.db.upsert_download(it)

        def torrent_stop() -> bool:
            return cancel_ev.is_set() or pause_ev.is_set() or stop_seed_ev.is_set() or self._stop_manager.is_set()

        def _rpc_remove_with_cancel_flag() -> None:
            with self._lock:
                del_f = download_id in self._delete_on_cancel
            try:
                rpc.remove(gid, delete_files=del_f)
            except TypeError:
                rpc.remove(gid)
            except Exception:
                pass

        last_persist = time.monotonic()
        seeding_started_at: float | None = None
        meta_started_at = time.monotonic()
        final_name = ""
        completed_cleanly = False
        removed_polls = 0
        unpause_attempts = 0
        rpc_err_streak = 0

        while not self._stop_manager.is_set():
            if cancel_ev.is_set():
                _rpc_remove_with_cancel_flag()
                raise _DownloadCancelled()
            if stop_seed_ev.is_set():
                try:
                    rpc.remove(gid)
                except Exception:
                    pass
                with self._lock:
                    it = self._items.get(download_id)
                    if it:
                        it.torrent_gid = ""
                        self.db.upsert_download(it)
                completed_cleanly = True
                break
            if pause_ev.is_set():
                rpc.pause(gid)
                raise _DownloadPaused()

            try:
                st = rpc.tell_status(gid)
                rpc_err_streak = 0
            except Exception as exc:
                rpc_err_streak += 1
                if rpc_err_streak < 3 and not torrent_stop():
                    self._sleep_interruptible(1.0, torrent_stop)
                    continue
                try:
                    rpc.pause(gid)
                except Exception:
                    pass
                eng_name = getattr(rpc, "engine_id", "torrent") or "torrent"
                raise RuntimeError(f"{eng_name} RPC error: {exc}") from exc

            a_status = str(st.get("status") or "")
            # Once metadata arrives for a magnet link, aria2c may follow with a real content GID
            followed_by = st.get("followedBy") or []
            if a_status in ("complete", "removed") and followed_by:
                gid = str(followed_by[0])
                removed_polls = 0
                with self._lock:
                    it = self._items.get(download_id)
                    if it:
                        it.torrent_gid = gid
                        self.db.upsert_download(it)
                self._sleep_interruptible(0.25, torrent_stop)
                continue

            if a_status == "error":
                try:
                    rpc.pause(gid)
                except Exception:
                    pass
                raise RuntimeError(str(st.get("errorMessage") or "BitTorrent download error"))
            if a_status == "removed":
                if cancel_ev.is_set():
                    raise _DownloadCancelled()
                removed_polls += 1
                if removed_polls >= 3:
                    raise RuntimeError("Torrent was removed unexpectedly by the BitTorrent backend")
                self._sleep_interruptible(0.5, torrent_stop)
                continue
            removed_polls = 0

            if a_status == "paused":
                if pause_ev.is_set() or self._stop_manager.is_set():
                    raise _DownloadPaused()
                unpause_attempts += 1
                if unpause_attempts <= 3:
                    try:
                        rpc.unpause(gid)
                    except Exception:
                        pass
                    self._sleep_interruptible(0.5, torrent_stop)
                    continue
                err_hint = str(st.get("errorMessage") or "").strip()
                raise RuntimeError(err_hint or "Torrent stayed paused unexpectedly in the BitTorrent backend")
            unpause_attempts = 0

            done = int(st.get("completedLength") or 0)
            total = int(st.get("totalLength") or 0)
            dl_bps = float(st.get("downloadSpeed") or 0)
            ul_bps = float(st.get("uploadSpeed") or 0)
            session_ul_bytes = int(st.get("uploadLength") or 0)
            cum_ul_bytes = max(prior_ul_bytes, session_ul_bytes) if resumed_existing_gid else (prior_ul_bytes + session_ul_bytes)
            seeders = int(st.get("numSeeders") or 0)
            peers = int(st.get("connections") or 0)
            raw_ratio = (cum_ul_bytes / total) if total > 0 else 0.0
            ratio = round(raw_ratio, 2)
            eta = int((total - done) / dl_bps) if (total > done and dl_bps > 1) else 0

            if total > checked_disk_total:
                try:
                    _ensure_disk_space(save_dir, total, already_allocated=done)
                    checked_disk_total = total
                except Exception:
                    try:
                        rpc.pause(gid)
                    except Exception:
                        pass
                    raise

            bt_info = (st.get("bittorrent") or {}).get("info") or {}
            bt_name = str(bt_info.get("name") or "")
            if bt_name:
                clean_bt = _sanitize_torrent_root_name(bt_name)
                if clean_bt:
                    final_name = clean_bt
            elif not final_name:
                files = st.get("files") or []
                if files and files[0].get("path"):
                    cand = Path(str(files[0]["path"])).name
                    if cand and not cand.startswith("[METADATA]"):
                        clean_cand = _sanitize_torrent_root_name(cand)
                        if clean_cand:
                            final_name = clean_cand

            now = time.monotonic()
            # Guard against dead magnets holding a download slot indefinitely
            if total == 0 and peers == 0 and seeders == 0 and (now - meta_started_at) >= 300.0:
                try:
                    rpc.remove(gid)
                except Exception:
                    pass
                with self._lock:
                    it = self._items.get(download_id)
                    if it:
                        it.torrent_gid = ""
                        self.db.upsert_download(it)
                raise RuntimeError("Magnet metadata timed out after 5 minutes with 0 peers — retry when peers are online")
            if total > 0 or peers > 0 or seeders > 0:
                meta_started_at = now

            seeding_now = total > 0 and done >= total and a_status == "active"
            if seeding_now and seeding_started_at is None:
                seeding_started_at = now
            elif not seeding_now:
                if seeding_started_at is not None:
                    prior_seed_secs += max(0.0, now - seeding_started_at)
                seeding_started_at = None
            cum_seed_secs = prior_seed_secs + (max(0.0, now - seeding_started_at) if seeding_started_at is not None else 0.0)
            persist_bt: dict[str, Any] | None = None
            with self._lock:
                it = self._items.get(download_id)
                cur_pf = self._pause_flags.get(download_id)
                if (
                    it is None
                    or cancel_ev.is_set()
                    or pause_ev.is_set()
                    or self._stop_manager.is_set()
                    or (cur_pf is not None and cur_pf is not pause_ev)
                    or it.status in ("completed", "paused")
                ):
                    break
                if final_name and (it.filename.startswith(("torrent-", "magnet_")) or bt_name):
                    it.filename = final_name
                it.downloaded_bytes = done
                if total > 0:
                    it.total_bytes = total
                it.speed_bps = 0.0 if seeding_now else dl_bps
                it.upload_bps = ul_bps
                it.seeders = seeders
                it.peers = peers
                it.share_ratio = ratio
                it.uploaded_bytes = cum_ul_bytes
                it.seeding_elapsed_secs = cum_seed_secs
                it.eta_seconds = 0 if seeding_now else eta
                it.status = "seeding" if seeding_now else "downloading"
                if now - last_persist >= 1.5:
                    last_persist = now
                    persist_bt = {
                        "total_bytes": it.total_bytes,
                        "downloaded_bytes": it.downloaded_bytes,
                        "speed_bps": it.speed_bps,
                        "eta_seconds": it.eta_seconds,
                        "seeders": it.seeders,
                        "peers": it.peers,
                        "upload_bps": it.upload_bps,
                        "share_ratio": it.share_ratio,
                        "uploaded_bytes": it.uploaded_bytes,
                        "seeding_elapsed_secs": it.seeding_elapsed_secs,
                        "status": it.status,
                        "filename": it.filename,
                    }
            if persist_bt is not None:
                self.db.update_download_progress(download_id, **persist_bt)
            self._emit_update()

            if seeding_now:
                complete_resume_grace = 0
                target_ratio = float(self.settings.torrent_seed_ratio or 0.0)
                target_mins = int(self.settings.torrent_seed_time_mins or 0)
                seed_done = (
                    stop_seed_ev.is_set()
                    or (target_ratio <= 0.0 and target_mins <= 0)
                    or (target_ratio > 0.0 and raw_ratio >= target_ratio)
                    or (target_mins > 0 and cum_seed_secs >= target_mins * 60.0)
                )
                if seed_done:
                    rpc.remove(gid)
                    with self._lock:
                        it = self._items.get(download_id)
                        if it:
                            it.torrent_gid = ""
                            it.uploaded_bytes = cum_ul_bytes
                            it.seeding_elapsed_secs = cum_seed_secs
                            self.db.upsert_download(it)
                    completed_cleanly = True
                    break

            if a_status == "complete":
                if complete_resume_grace > 0:
                    complete_resume_grace -= 1
                    self._sleep_interruptible(0.5, torrent_stop)
                    continue
                rpc.remove(gid)
                with self._lock:
                    it = self._items.get(download_id)
                    if it:
                        it.torrent_gid = ""
                        self.db.upsert_download(it)
                completed_cleanly = True
                break

            self._sleep_interruptible(0.5, torrent_stop)

        if not completed_cleanly:
            if cancel_ev.is_set():
                _rpc_remove_with_cancel_flag()
                raise _DownloadCancelled()
            if stop_seed_ev.is_set():
                try:
                    rpc.remove(gid)
                except Exception:
                    pass
                with self._lock:
                    it = self._items.get(download_id)
                    if it:
                        it.torrent_gid = ""
                        self.db.upsert_download(it)
            else:
                try:
                    rpc.pause(gid)
                except Exception:
                    pass
                raise _DownloadPaused()

        with self._lock:
            it = self._items.get(download_id)
            if it is None:
                raise _DownloadCancelled()
            return Path(it.save_dir) / (final_name or it.filename)

    def _download_ftp(
        self,
        download_id: str,
        pause_ev: threading.Event,
        cancel_ev: threading.Event,
    ) -> Path:
        with self._lock:
            item = self._items.get(download_id)
            if item is None or cancel_ev.is_set():
                raise _DownloadCancelled()
            url = item.resolved_url or item.url
            save_dir = Path(item.save_dir)
            save_dir.mkdir(parents=True, exist_ok=True)
            part_candidate = save_dir / f"{item.filename}.aetherpart"
            reserved = self._reserved_filenames(save_dir, download_id)
            can_resume = part_candidate.exists() and (item.downloaded_bytes > 0) and (
                item.filename.lower() not in reserved
            )
            if can_resume:
                target_path = save_dir / item.filename
            else:
                if item.filename.lower() not in reserved and part_candidate.exists():
                    try:
                        if part_candidate.stat().st_size == 0:
                            _safe_unlink(part_candidate)
                    except OSError:
                        pass
                target_path = _unique_target_path(save_dir, item.filename, reserved=reserved)
                item.filename = target_path.name
                item.downloaded_bytes = 0
                self.db.upsert_download(item)
            part_path = Path(f"{target_path}.aetherpart")
            self._active_part_paths[download_id] = part_path

        def should_stop() -> bool:
            return pause_ev.is_set() or cancel_ev.is_set() or self._stop_manager.is_set()

        parsed = urlparse(url)
        host = parsed.hostname or ""
        # ftplib.FTP_TLS uses Explicit FTPS (AUTH TLS on port 21)
        port = parsed.port or 21
        remote_path = unquote(parsed.path)
        existing = part_path.stat().st_size if part_path.exists() else 0

        ftp_cls = ftplib.FTP_TLS if parsed.scheme.lower() == "ftps" else ftplib.FTP
        ftp = ftp_cls()
        ftp.connect(host, port, timeout=20)
        ftp_ok = False
        try:
            ftp_user = unquote(parsed.username) if parsed.username else "anonymous"
            ftp_pass = unquote(parsed.password) if parsed.password else "anonymous@"
            ftp.login(ftp_user, ftp_pass)
            if isinstance(ftp, ftplib.FTP_TLS):
                ftp.prot_p()
            ftp.voidcmd("TYPE I")
            total_sz = 0
            try:
                sz = ftp.size(remote_path)
                if sz and sz > 0:
                    total_sz = int(sz)
            except Exception:
                pass

            if total_sz > 0:
                _ensure_disk_space(save_dir, total_sz, already_allocated=existing)
                if existing == total_sz:
                    written = existing
                    conn = None
                else:
                    if existing > total_sz:
                        existing = 0
                    conn = None
            else:
                conn = None

            if total_sz == 0 or existing < total_sz:
                use_rest = existing > 0
                try:
                    conn = ftp.transfercmd(f"RETR {remote_path}", rest=existing if use_rest else None)
                except ftplib.error_perm:
                    if use_rest:
                        existing = 0
                        use_rest = False
                        conn = ftp.transfercmd(f"RETR {remote_path}")
                    else:
                        raise
                mode = "ab" if use_rest else "wb"
                written = existing
                meter = SpeedMeter()
                last_persist = time.monotonic()
                last_ui_tick = 0.0
                ftp_head_buf = bytearray()
                ftp_enc_done = use_rest
                stall_timeout_s = 25.0
                last_data_ts = time.monotonic()
                try:
                    conn.settimeout(2.0)
                    if hasattr(socket, "IPPROTO_TCP") and hasattr(socket, "TCP_NODELAY"):
                        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except OSError:
                    pass

                with open(part_path, mode, buffering=1024 * 1024) as fp:
                    try:
                        while not should_stop():
                            try:
                                data = conn.recv(262144)
                            except TimeoutError:
                                if (time.monotonic() - last_data_ts) >= stall_timeout_s:
                                    raise RuntimeError("FTP transfer timed out while waiting for data")
                                continue
                            if not data:
                                break
                            last_data_ts = time.monotonic()
                            self._limiter.consume(len(data), should_stop)
                            if should_stop():
                                break
                            fp.write(data)
                            written += len(data)
                            if not ftp_enc_done:
                                ftp_head_buf.extend(data[: max(0, 8192 - len(ftp_head_buf))])
                                if len(ftp_head_buf) >= 64:
                                    res_enc = self._check_incoming_archive_bytes(
                                        download_id, bytes(ftp_head_buf), total_bytes=total_sz
                                    )
                                    if res_enc is not None or len(ftp_head_buf) >= 8192:
                                        ftp_enc_done = True
                            now = time.monotonic()
                            meter.record(len(data), now)
                            if (now - last_ui_tick) >= 0.1 or (total_sz > 0 and written >= total_sz):
                                last_ui_tick = now
                                bps = meter.sample(now)
                                eta = int((total_sz - written) / bps) if (total_sz > written and bps > 1) else 0
                                persist_ftp: tuple[int, int, float, int] | None = None
                                with self._lock:
                                    self._last_progress_ts[download_id] = now
                                    it = self._items.get(download_id)
                                    if it:
                                        it.downloaded_bytes = written
                                        if total_sz > 0:
                                            it.total_bytes = total_sz
                                        it.speed_bps = bps
                                        it.eta_seconds = eta
                                        if now - last_persist >= 1.5:
                                            last_persist = now
                                            persist_ftp = (it.total_bytes, it.downloaded_bytes, it.speed_bps, it.eta_seconds)
                                if persist_ftp is not None:
                                    self.db.update_download_progress(
                                        download_id,
                                        total_bytes=persist_ftp[0],
                                        downloaded_bytes=persist_ftp[1],
                                        speed_bps=persist_ftp[2],
                                        eta_seconds=persist_ftp[3],
                                    )
                                self._emit_update()
                    finally:
                        conn.close()
                if not should_stop():
                    try:
                        ftp.voidresp()
                    except Exception as vexc:
                        if total_sz == 0:
                            raise RuntimeError(f"FTP transfer interrupted before completion: {vexc}") from vexc
            if not should_stop() and not (total_sz > 0 and written < total_sz):
                ftp_ok = True
        finally:
            try:
                ftp.close()
            except Exception:
                pass
            if not ftp_ok or should_stop():
                if part_path.exists():
                    try:
                        if part_path.stat().st_size == 0:
                            _safe_unlink(part_path)
                    except OSError:
                        pass

        if cancel_ev.is_set():
            raise _DownloadCancelled()
        if pause_ev.is_set() or self._stop_manager.is_set():
            raise _DownloadPaused()
        if total_sz > 0 and written < total_sz:
            raise RuntimeError(f"Incomplete FTP stream ({written} / {total_sz} bytes received)")

        with self._lock:
            latest = self._items.get(download_id)
            if latest is None or cancel_ev.is_set():
                raise _DownloadCancelled()
            target_path = Path(latest.save_dir) / latest.filename
        renamed_part = Path(f"{target_path}.aetherpart")
        src_part = renamed_part if renamed_part.exists() else part_path
        if target_path.exists() and src_part.resolve() != target_path.resolve():
            with self._lock:
                if cancel_ev.is_set() or download_id not in self._items:
                    raise _DownloadCancelled()
                reserved = self._reserved_filenames(target_path.parent, download_id)
                target_path = _unique_target_path(target_path.parent, target_path.name, reserved=reserved)
                latest_r = self._items.get(download_id)
                if latest_r:
                    latest_r.filename = target_path.name
        _safe_replace(src_part, target_path)
        return target_path

    def _http_headers(self, url: str, extra: dict[str, str] | None = None) -> dict[str, str]:
        headers = {
            "User-Agent": USER_AGENT,
            "Accept-Encoding": "identity",
        }
        ref = origin_referer(url)
        if ref:
            headers["Referer"] = ref
        if extra:
            lower_map = {k.lower(): k for k in headers}
            for k, v in extra.items():
                prev = lower_map.get(k.lower())
                if prev and prev != k:
                    del headers[prev]
                headers[k] = v
                lower_map[k.lower()] = k
        return headers

    def _download_http(
        self,
        download_id: str,
        pause_ev: threading.Event,
        cancel_ev: threading.Event,
        *,
        proxy_url: str | None = None,
        local_address: str | None = None,
    ) -> Path:
        with self._lock:
            item = self._items.get(download_id)
            if item is None or cancel_ev.is_set():
                raise _DownloadCancelled()
            orig_url = item.url
            orig_filename = item.filename
            raw_resolved = (item.resolved_url or "").strip()
            is_unresolved = (not raw_resolved) or (raw_resolved == orig_url)
            url = normalize_share_url(raw_resolved or orig_url)
            extra_headers = dict(item.extra_headers or {})
            save_dir = Path(item.save_dir)
            save_dir.mkdir(parents=True, exist_ok=True)
            reserved = self._reserved_filenames(save_dir, download_id)
            part_candidate = save_dir / f"{item.filename}.aetherpart"
            part_exists = part_candidate.exists()
            resuming = part_exists and (bool(item.chunks) or item.downloaded_bytes > 0) and (
                item.filename.lower() not in reserved
            )
            if resuming:
                target_path = save_dir / item.filename
            else:
                if item.filename.lower() not in reserved and part_exists:
                    try:
                        if part_candidate.stat().st_size == 0:
                            _safe_unlink(part_candidate)
                    except OSError:
                        pass
                target_path = _unique_target_path(save_dir, item.filename, reserved=reserved)
                item.filename = target_path.name
                item.chunks = []
                item.downloaded_bytes = 0
                self.db.upsert_download(item)
            part_path = Path(f"{target_path}.aetherpart")
            self._active_part_paths[download_id] = part_path
            desired_chunks = self.settings.chunks_per_download
            quality_label = item.quality_label

        def should_stop() -> bool:
            return pause_ev.is_set() or cancel_ev.is_set() or self._stop_manager.is_set()

        cookie_jar = load_cookie_jar(self.settings.cookies_browser, self.settings.cookies_file)

        # Refresh host-specific direct URL & headers ONLY when unresolved (raw resolved_url empty or == orig_url);
        # expired resolved URLs refresh on demand via _refresh_expired_host_url() on HTTP 403/410.
        is_debrid = quality_label == "Debrid Direct"
        skip_re_resolve = (is_debrid or quality_label == "Captured") and not is_unresolved
        needs_re_resolve = is_file_host(orig_url) or (is_debrid and is_unresolved)
        if not skip_re_resolve and needs_re_resolve and is_unresolved:
            try:
                resolved_list: list[Any] = []
                if is_file_host(orig_url):
                    resolved_list = (
                        self._call_resolve_file_host(
                            orig_url,
                            cookie_jar=cookie_jar,
                            proxy_url=proxy_url,
                            local_address=local_address,
                        )
                        or []
                    )
                elif is_debrid:
                    if not (
                        self.settings.debrid_provider
                        and self.settings.debrid_provider != "none"
                        and (self.settings.debrid_api_key or "").strip()
                    ):
                        raise RuntimeError("Debrid provider is not configured — cannot re-resolve Debrid download link.")
                    from .debrid import unrestrict_link

                    if proxy_url:
                        try:
                            deb_item = unrestrict_link(
                                self.settings.debrid_provider,
                                self.settings.debrid_api_key,
                                orig_url,
                                proxy_url=proxy_url,
                            )
                        except TypeError as texc:
                            if "unexpected keyword argument" not in str(texc):
                                raise
                            deb_item = unrestrict_link(
                                self.settings.debrid_provider,
                                self.settings.debrid_api_key,
                                orig_url,
                            )
                    else:
                        deb_item = unrestrict_link(
                            self.settings.debrid_provider,
                            self.settings.debrid_api_key,
                            orig_url,
                        )
                    if deb_item is None:
                        raise RuntimeError("Debrid provider could not unrestrict this link.")
                    resolved_list = [deb_item]
                if resolved_list:
                    first = next((x for x in resolved_list if x.filename == target_path.name), resolved_list[0])
                    if first.status == "error":
                        raise RuntimeError(first.error or "Failed to resolve host download link")
                    if first.resolved_url:
                        url = first.resolved_url
                        extra_headers = dict(first.extra_headers or {})
                        size_mismatch = False
                        with self._lock:
                            it_chk_sz = self._items.get(download_id)
                            if (
                                it_chk_sz is not None
                                and first.size_bytes > 0
                                and it_chk_sz.total_bytes > 0
                                and first.size_bytes != it_chk_sz.total_bytes
                            ):
                                size_mismatch = True
                        if size_mismatch:
                            for stale_p in {part_path, self._active_part_paths.get(download_id)}:
                                if stale_p is not None and stale_p.exists():
                                    try:
                                        _safe_unlink(stale_p)
                                    except OSError:
                                        pass
                            resuming = False
                        with self._lock:
                            it = self._items.get(download_id)
                            if it:
                                it.resolved_url = url
                                it.extra_headers = extra_headers
                                if first.speed_tier == "debrid":
                                    is_debrid = True
                                    it.quality_label = "Debrid Direct"
                                    it.host_key = ""
                                elif first.host_key:
                                    it.host_key = first.host_key
                                if size_mismatch:
                                    it.chunks = []
                                    it.downloaded_bytes = 0
                                    it.etag = ""
                                    it.last_modified = ""
                                    it.total_bytes = first.size_bytes
                                elif first.size_bytes > 0 and it.total_bytes == 0:
                                    it.total_bytes = first.size_bytes
                                if (
                                    not resuming
                                    and first.filename
                                    and (
                                        "." not in orig_filename
                                        or orig_filename.lower() == (urlparse(orig_url).hostname or "").lower()
                                        or orig_filename.lower().endswith((".html", ".htm", ".php"))
                                    )
                                ):
                                    res_now = self._reserved_filenames(save_dir, download_id)
                                    new_tp = _unique_target_path(save_dir, first.filename, reserved=res_now)
                                    it.filename = new_tp.name
                                    it.category = infer_category(it.filename)
                                    self._active_part_paths[download_id] = Path(f"{save_dir / it.filename}.aetherpart")
                                if first.supports_range:
                                    it.supports_range = True
                                self.db.upsert_download(it)
            except (_QuotaCooldownError, _PermanentHttpError, _InsufficientDiskSpaceError, _DownloadCancelled, _DownloadPaused):
                raise
            except HostCooldownDetected as hcd:
                raise _QuotaCooldownError(
                    hcd.wait_seconds,
                    hcd.host_key or host_key_from_url(orig_url) or "http",
                    hcd.message,
                    exact=hcd.exact,
                ) from hcd
            except httpx.ProxyError:
                raise
            except (httpx.ConnectError, httpx.ConnectTimeout):
                if proxy_url or local_address:
                    raise
            except RuntimeError:
                raise
            except Exception:
                pass

        with self._lock:
            item = self._items.get(download_id)
            if item is None or cancel_ev.is_set():
                raise _DownloadCancelled()
            url = normalize_share_url(item.resolved_url or item.url)
            extra_headers = dict(item.extra_headers or {})
            target_path = Path(item.save_dir) / item.filename
            part_path = Path(f"{target_path}.aetherpart")
            total_bytes = item.total_bytes
            supports_range = item.supports_range
            has_saved_chunks = bool(item.chunks) and part_path.exists()
            quality_label = item.quality_label
            is_debrid = quality_label == "Debrid Direct"
            host_key = "" if is_debrid else (item.host_key or host_key_from_url(orig_url) or host_key_from_url(url))
            if host_key and not item.host_key and not is_debrid:
                item.host_key = host_key
                self.db.upsert_download(item)

        if total_bytes > 0:
            existing_alloc = _allocated_disk_bytes(part_path) if part_path.exists() else 0
            _ensure_disk_space(save_dir, total_bytes, already_allocated=existing_alloc)

        eff_chunks = self._effective_chunks_for_item(
            orig_url,
            url,
            host_key,
            desired_chunks,
            quality_label=quality_label,
            supports_range=supports_range,
        )
        prem_mc = bool(getattr(self.settings, "premium_multi_chunk", False))
        is_strict_host = (
            not prem_mc
            and not is_debrid
            and (
                (host_key or "").lower() in SINGLE_CONNECTION_HOSTS
                or any(
                    _host_matches_token((urlparse(u).hostname or "").lower(), tok)
                    for u in (orig_url, url)
                    for tok in SINGLE_CONNECTION_HOSTS
                )
            )
        )
        # Upgrade resumed single-stream Range downloads to multi-chunk if significant remaining bytes exist
        if (
            resuming
            and not has_saved_chunks
            and supports_range
            and eff_chunks > 1
            and not is_strict_host
            and total_bytes >= CHUNK_THRESHOLD_BYTES
            and part_path.exists()
        ):
            existing_single = part_path.stat().st_size
            rem_single = total_bytes - existing_single
            if 0 < existing_single < total_bytes and rem_single >= CHUNK_THRESHOLD_BYTES:
                step_r = rem_single // eff_chunks
                upgraded_chunks: list[dict[str, int]] = []
                for idx in range(eff_chunks):
                    c_start = 0 if idx == 0 else (existing_single + idx * step_r)
                    c_end = (total_bytes - 1) if idx == eff_chunks - 1 else (existing_single + (idx + 1) * step_r - 1)
                    c_cur = existing_single if idx == 0 else c_start
                    upgraded_chunks.append({"id": idx, "start": c_start, "end": c_end, "current": c_cur})
                with self._lock:
                    it_up = self._items.get(download_id)
                    if it_up:
                        it_up.chunks = upgraded_chunks
                        self.db.upsert_download(it_up)
                has_saved_chunks = True

        use_multi_chunk = (
            eff_chunks > 1
            and total_bytes >= CHUNK_THRESHOLD_BYTES
            and (has_saved_chunks or (supports_range and not resuming and not is_strict_host))
        )
        # CRITICAL: If a preallocated multi-chunk .aetherpart is resuming in single-stream mode (e.g., eff_chunks dropped to 1),
        # truncate on disk FIRST, then clear chunks in DB so SIGKILL between the two can NEVER expose zero-filled extents as 100%!
        if not use_multi_chunk and has_saved_chunks:
            keep_prefix = 0
            with self._lock:
                it_tr = self._items.get(download_id)
                saved_chunks = list(it_tr.chunks) if (it_tr and it_tr.chunks) else []
            if saved_chunks and part_path.exists():
                for ch in sorted(saved_chunks, key=lambda c: c.get("start", 0)):
                    if ch.get("start", 0) != keep_prefix:
                        break
                    cur = max(ch.get("start", 0), int(ch.get("current", 0)))
                    keep_prefix = cur
                    if cur <= int(ch.get("end", -1)):
                        break
                try:
                    keep_prefix = min(keep_prefix, part_path.stat().st_size)
                except OSError:
                    keep_prefix = 0
            if keep_prefix > 0 and part_path.exists():
                try:
                    os.truncate(part_path, keep_prefix)
                except OSError:
                    keep_prefix = 0
                    try:
                        _safe_unlink(part_path)
                    except OSError:
                        pass
            else:
                keep_prefix = 0
                try:
                    _safe_unlink(part_path)
                except OSError:
                    pass
            with self._lock:
                it_tr = self._items.get(download_id)
                if it_tr:
                    it_tr.chunks = []
                    it_tr.downloaded_bytes = keep_prefix
                    self.db.upsert_download(it_tr)
            has_saved_chunks = False
            resuming = keep_prefix > 0 and part_path.exists()

        use_stream_first = (
            not use_multi_chunk
            and eff_chunks > 1
            and not resuming
            and (total_bytes == 0 or (total_bytes >= CHUNK_THRESHOLD_BYTES and (not supports_range or is_strict_host)))
        )

        expect_file = bool(
            is_file_host(orig_url) or host_key or is_debrid or quality_label == "Captured"
        ) and not target_path.name.lower().endswith((".html", ".htm", ".xhtml"))

        def _refresh_expired_host_url() -> tuple[str, dict[str, str]] | None:
            if not is_file_host(orig_url) and not is_debrid:
                return None
            try:
                refreshed: list[Any] = []
                if is_file_host(orig_url):
                    refreshed = (
                        self._call_resolve_file_host(
                            orig_url,
                            cookie_jar=cookie_jar,
                            proxy_url=proxy_url,
                            local_address=local_address,
                            fallback_host_key=host_key,
                        )
                        or []
                    )
                elif (
                    is_debrid
                    and self.settings.debrid_provider
                    and self.settings.debrid_provider != "none"
                    and (self.settings.debrid_api_key or "").strip()
                ):
                    from .debrid import unrestrict_link

                    if proxy_url:
                        try:
                            deb_item = unrestrict_link(
                                self.settings.debrid_provider,
                                self.settings.debrid_api_key,
                                orig_url,
                                proxy_url=proxy_url,
                            )
                        except TypeError as texc:
                            if "unexpected keyword argument" not in str(texc):
                                raise
                            deb_item = unrestrict_link(
                                self.settings.debrid_provider,
                                self.settings.debrid_api_key,
                                orig_url,
                            )
                    else:
                        deb_item = unrestrict_link(
                            self.settings.debrid_provider,
                            self.settings.debrid_api_key,
                            orig_url,
                        )
                    if deb_item is not None:
                        refreshed = [deb_item]
                if not refreshed:
                    return None
                cand = next((x for x in refreshed if x.filename == target_path.name), refreshed[0])
                new_hdrs = dict(cand.extra_headers or {})
                if cand.status == "ready" and cand.resolved_url and (cand.resolved_url != url or new_hdrs != extra_headers):
                    new_u = cand.resolved_url
                    with self._lock:
                        it = self._items.get(download_id)
                        if it:
                            if new_u != url:
                                it.etag = ""
                                it.last_modified = ""
                            it.resolved_url = new_u
                            it.extra_headers = new_hdrs
                            self.db.upsert_download(it)
                    return new_u, new_hdrs
            except _QuotaCooldownError:
                raise
            except Exception:
                pass
            return None

        def _execute_multi_chunk_with_stepdown(
            mc_url: str,
            mc_headers: dict[str, str],
            mc_part: Path,
            mc_total: int,
            mc_chunks: int,
            mc_supports_range: bool,
        ) -> None:
            cur_chunks = mc_chunks
            url_refreshed_mc = False
            if_range_restarts = 0
            fallback_single = False
            single_preserve_range = mc_supports_range
            while cur_chunks > 1:
                try:
                    self._run_multi_chunk_http(
                        download_id,
                        mc_url,
                        mc_headers,
                        mc_part,
                        mc_total,
                        cur_chunks,
                        pause_ev,
                        cancel_ev,
                        should_stop,
                        host_key=host_key,
                        cookies=cookie_jar,
                        expect_file=expect_file,
                        proxy_url=proxy_url,
                        local_address=local_address,
                    )
                    break
                except _DownshiftToSingleStream as ds_exc:
                    ds_status = int(getattr(ds_exc, "status_code", 0) or 0)
                    preserve_range = bool(getattr(ds_exc, "preserve_range", True))
                    if_range_mismatch = bool(getattr(ds_exc, "if_range_mismatch", False))
                    single_preserve_range = preserve_range

                    # Remote file changed since pause (If-Range returned 200 OK): unlink stale part BEFORE clearing DB
                    if if_range_mismatch and if_range_restarts < 2:
                        if_range_restarts += 1
                        new_total = int(getattr(ds_exc, "new_total_bytes", 0) or 0)
                        new_etag = str(getattr(ds_exc, "new_etag", "") or "")
                        new_lm = str(getattr(ds_exc, "new_last_modified", "") or "")
                        try:
                            _safe_unlink(mc_part)
                        except OSError:
                            pass
                        part_removed = not mc_part.exists()
                        with self._lock:
                            it = self._items.get(download_id)
                            if it:
                                it.chunks = []
                                it.downloaded_bytes = 0
                                it.etag = new_etag
                                it.last_modified = new_lm
                                if new_total > 0:
                                    it.total_bytes = new_total
                                else:
                                    it.total_bytes = 0
                                self.db.upsert_download(it)
                        if new_total >= CHUNK_THRESHOLD_BYTES and part_removed:
                            mc_total = new_total
                            _ensure_disk_space(save_dir, mc_total)
                            continue
                        fallback_single = True
                        single_preserve_range = (new_total > 0) and part_removed
                        break

                    # If 403/410 came from an expired temporary host URL, refresh once without stepping down or poisoning host caps
                    if ds_status in (403, 410) and not url_refreshed_mc:
                        refreshed_pair = _refresh_expired_host_url()
                        if refreshed_pair:
                            mc_url, mc_headers = refreshed_pair
                            url_refreshed_mc = True
                            continue
                    if ds_status == 410:
                        raise _PermanentHttpError("HTTP 410 Gone while downloading")

                    # Preserve any contiguous completed prefix from chunk 0 so stepped-down or single-stream resumes cleanly
                    keep_prefix = 0
                    existing_chunks_valid = False
                    has_non_prefix_progress = False
                    with self._lock:
                        it = self._items.get(download_id)
                        if it and preserve_range and it.chunks and mc_part.exists():
                            try:
                                part_sz_now = mc_part.stat().st_size
                            except OSError:
                                part_sz_now = -1
                            existing_chunks_valid = self._chunks_valid_for_file(it.chunks, mc_total, part_sz_now)
                            sorted_ch = sorted(it.chunks, key=lambda c: c.get("start", 0))
                            for ch in sorted_ch:
                                if ch.get("start", 0) != keep_prefix:
                                    break
                                cur = max(ch.get("start", 0), int(ch.get("current", 0)))
                                keep_prefix = cur
                                if cur <= int(ch.get("end", -1)):
                                    break
                            has_non_prefix_progress = any(
                                int(ch.get("current", 0)) > int(ch.get("start", 0))
                                and int(ch.get("start", 0)) >= keep_prefix
                                for ch in sorted_ch
                            )

                    cap_keys = (host_key, (urlparse(mc_url).hostname or "").lower())
                    next_chunks = max(1, cur_chunks // 2) if preserve_range else 1
                    self._record_runtime_host_cap(cap_keys, next_chunks)

                    if preserve_range and next_chunks > 1 and existing_chunks_valid and has_non_prefix_progress:
                        # Keep existing preallocated multi/bisected chunks intact when non-contiguous upper chunks hold data
                        cur_chunks = next_chunks
                        self._sleep_interruptible(0.35, should_stop)
                        if cancel_ev.is_set():
                            raise _DownloadCancelled()
                        if pause_ev.is_set() or self._stop_manager.is_set():
                            raise _DownloadPaused()
                        continue

                    remaining_bytes = max(0, mc_total - keep_prefix)
                    if preserve_range and next_chunks > 1 and remaining_bytes >= CHUNK_THRESHOLD_BYTES:
                        # Partition the remaining [keep_prefix, mc_total - 1] evenly across all `next_chunks` workers
                        new_chunks: list[dict[str, int]] = []
                        step = remaining_bytes // next_chunks
                        for idx in range(next_chunks):
                            c_start = 0 if idx == 0 else (keep_prefix + idx * step)
                            c_end = (mc_total - 1) if idx == next_chunks - 1 else (keep_prefix + (idx + 1) * step - 1)
                            c_cur = keep_prefix if idx == 0 else c_start
                            new_chunks.append({"id": idx, "start": c_start, "end": c_end, "current": c_cur})
                        with self._lock:
                            it = self._items.get(download_id)
                            if it:
                                it.chunks = new_chunks
                                it.downloaded_bytes = keep_prefix
                                self.db.upsert_download(it)
                        self._emit_update(force=True)
                        cur_chunks = next_chunks
                        self._sleep_interruptible(0.35, should_stop)
                        if cancel_ev.is_set():
                            raise _DownloadCancelled()
                        if pause_ev.is_set() or self._stop_manager.is_set():
                            raise _DownloadPaused()
                        continue

                    if keep_prefix > 0 and mc_part.exists():
                        try:
                            keep_prefix = min(keep_prefix, mc_part.stat().st_size)
                            if keep_prefix > 0:
                                os.truncate(mc_part, keep_prefix)
                        except OSError:
                            keep_prefix = 0
                    if keep_prefix == 0:
                        try:
                            _safe_unlink(mc_part)
                        except OSError:
                            pass
                    with self._lock:
                        it = self._items.get(download_id)
                        if it:
                            it.chunks = []
                            it.downloaded_bytes = keep_prefix
                            if not preserve_range:
                                it.supports_range = False
                                it.etag = ""
                                it.last_modified = ""
                            self.db.upsert_download(it)
                    fallback_single = True
                    break

            if fallback_single:
                self._run_single_stream_http(
                    download_id,
                    mc_url,
                    mc_headers,
                    mc_part,
                    single_preserve_range,
                    pause_ev,
                    cancel_ev,
                    should_stop,
                    host_key=host_key,
                    cookies=cookie_jar,
                    expect_file=expect_file,
                    refresh_url_cb=_refresh_expired_host_url,
                    proxy_url=proxy_url,
                    local_address=local_address,
                )

        http_ok = False
        try:
            if use_multi_chunk:
                _execute_multi_chunk_with_stepdown(url, extra_headers, part_path, total_bytes, eff_chunks, supports_range)
            elif use_stream_first:
                handoff = self._run_stream_first_dynamic_http(
                    download_id,
                    orig_url,
                    url,
                    extra_headers,
                    save_dir,
                    part_path,
                    eff_chunks,
                    pause_ev,
                    cancel_ev,
                    should_stop,
                    host_key=host_key,
                    cookies=cookie_jar,
                    expect_file=expect_file,
                    refresh_url_cb=_refresh_expired_host_url,
                    prefer_cffi_first=(quality_label == "Captured"),
                    proxy_url=proxy_url,
                    local_address=local_address,
                )
                if handoff is not None:
                    mode = handoff[0]
                    if mode == "multi_chunk":
                        _, h_url, h_headers, h_part, h_total, h_chunks = handoff
                        _execute_multi_chunk_with_stepdown(h_url, h_headers, h_part, h_total, h_chunks, True)
                    elif mode == "single_stream":
                        _, h_url, h_headers, h_part, h_supports_range = handoff
                        self._run_single_stream_http(
                            download_id,
                            h_url,
                            h_headers,
                            h_part,
                            h_supports_range,
                            pause_ev,
                            cancel_ev,
                            should_stop,
                            host_key=host_key,
                            cookies=cookie_jar,
                            expect_file=expect_file,
                            refresh_url_cb=_refresh_expired_host_url,
                            prefer_cffi_first=(quality_label == "Captured"),
                            proxy_url=proxy_url,
                            local_address=local_address,
                        )
            else:
                self._run_single_stream_http(
                    download_id,
                    url,
                    extra_headers,
                    part_path,
                    supports_range,
                    pause_ev,
                    cancel_ev,
                    should_stop,
                    host_key=host_key,
                    cookies=cookie_jar,
                    expect_file=expect_file,
                    refresh_url_cb=_refresh_expired_host_url,
                    prefer_cffi_first=(quality_label == "Captured"),
                    proxy_url=proxy_url,
                    local_address=local_address,
                )
            http_ok = True
        finally:
            if not http_ok or should_stop():
                cand_parts: list[Path] = [part_path]
                with self._lock:
                    it_chk = self._items.get(download_id)
                    has_mc = bool(it_chk and it_chk.chunks)
                    act_p = self._active_part_paths.get(download_id)
                    if act_p is not None and act_p not in cand_parts:
                        cand_parts.append(act_p)
                    if it_chk is not None:
                        lat_p = Path(it_chk.save_dir) / f"{it_chk.filename}.aetherpart"
                        if lat_p not in cand_parts:
                            cand_parts.append(lat_p)
                if not has_mc:
                    for cp in cand_parts:
                        if cp.exists():
                            try:
                                if cp.stat().st_size == 0:
                                    _safe_unlink(cp)
                            except OSError:
                                pass

        if cancel_ev.is_set():
            raise _DownloadCancelled()
        if pause_ev.is_set() or self._stop_manager.is_set():
            raise _DownloadPaused()

        with self._lock:
            latest = self._items.get(download_id)
            if latest is None or cancel_ev.is_set():
                raise _DownloadCancelled()
            target_path = Path(latest.save_dir) / latest.filename
        renamed_part = Path(f"{target_path}.aetherpart")
        src_part = renamed_part if renamed_part.exists() else part_path
        if target_path.exists() and src_part.resolve() != target_path.resolve():
            with self._lock:
                if cancel_ev.is_set() or download_id not in self._items:
                    raise _DownloadCancelled()
                reserved = self._reserved_filenames(target_path.parent, download_id)
                target_path = _unique_target_path(target_path.parent, target_path.name, reserved=reserved)
                latest_r = self._items.get(download_id)
                if latest_r:
                    latest_r.filename = target_path.name
        _safe_replace(src_part, target_path)
        return target_path

    def _record_runtime_host_cap(
        self,
        keys: tuple[str, ...],
        max_chunks: int,
        ttl: float = HOST_CAP_TTL_SECONDS,
    ) -> None:
        cap = max(1, int(max_chunks))
        now = time.monotonic()
        exp = now + max(1.0, float(ttl))
        with self._lock:
            for raw in keys:
                k = (raw or "").strip().lower()
                if not k:
                    continue
                prev = self._host_chunk_caps.get(k)
                eff_cap = min(prev[0], cap) if (prev is not None and prev[1] > now) else cap
                self._host_chunk_caps[k] = (eff_cap, exp)
                if eff_cap <= 1:
                    self._single_conn_hosts.add(k)
                else:
                    self._single_conn_hosts.discard(k)

    def _get_runtime_host_cap(self, keys: tuple[str, ...]) -> int | None:
        now = time.monotonic()
        best: int | None = None
        with self._lock:
            for raw in keys:
                k = (raw or "").strip().lower()
                if not k:
                    continue
                entry = self._host_chunk_caps.get(k)
                if entry is not None:
                    cap, exp = entry
                    if exp <= now:
                        self._host_chunk_caps.pop(k, None)
                        self._single_conn_hosts.discard(k)
                    else:
                        best = cap if best is None else min(best, cap)
                elif k in self._single_conn_hosts:
                    best = 1
        return best

    def _effective_chunks_for_item(
        self,
        orig_url: str,
        resolved_url: str,
        host_key: str,
        desired_chunks: int,
        *,
        quality_label: str = "",
        supports_range: bool = False,
    ) -> int:
        clamped_desired = max(1, min(MAX_CHUNKS_PER_DOWNLOAD, int(desired_chunks or 1)))
        if clamped_desired <= 1:
            return 1
        if quality_label == "Debrid Direct":
            return clamped_desired
        low_res = (resolved_url or "").lower()
        if any(hint in low_res for hint in DEBRID_CDN_HINTS):
            return clamped_desired

        hk = (host_key or "").lower()
        doms = tuple(
            d
            for d in (
                (urlparse(orig_url or "").hostname or "").lower(),
                (urlparse(resolved_url or "").hostname or "").lower(),
            )
            if d
        )
        runtime_cap = self._get_runtime_host_cap((hk, *doms))
        cap = clamped_desired if runtime_cap is None else min(clamped_desired, runtime_cap)
        return max(1, cap)

    def _sleep_interruptible(self, seconds: float, should_stop: Callable[[], bool]) -> None:
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if should_stop():
                return
            time.sleep(0.08)

    @staticmethod
    def _chunks_valid_for_file(chunks: list[dict[str, int]], total_bytes: int, file_size: int) -> bool:
        if not chunks or total_bytes <= 0 or file_size != total_bytes:
            return False
        ordered = sorted(chunks, key=lambda c: int(c.get("start", -1)))
        expected = 0
        for ch in ordered:
            start = int(ch.get("start", -1))
            end = int(ch.get("end", -1))
            cur = int(ch.get("current", -1))
            if start != expected or end < start or not (start <= cur <= end + 1):
                return False
            expected = end + 1
        return expected == total_bytes

    def _run_multi_chunk_http(
        self,
        download_id: str,
        url: str,
        extra_headers: dict[str, str],
        part_path: Path,
        total_bytes: int,
        num_chunks: int,
        pause_ev: threading.Event,
        cancel_ev: threading.Event,
        should_stop: Callable[[], bool],
        *,
        host_key: str = "",
        cookies: Any = None,
        expect_file: bool = False,
        proxy_url: str | None = None,
        local_address: str | None = None,
    ) -> None:
        num_chunks = max(1, min(MAX_CHUNKS_PER_DOWNLOAD, int(num_chunks or 1)))
        if cancel_ev.is_set():
            raise _DownloadCancelled()
        if pause_ev.is_set() or self._stop_manager.is_set():
            raise _DownloadPaused()

        with self._lock:
            item = self._items.get(download_id)
            if item is None or cancel_ev.is_set():
                raise _DownloadCancelled()
            saved_chunks = [dict(c) for c in item.chunks] if item.chunks else []
            if_range_val = item.etag or item.last_modified

        part_size = part_path.stat().st_size if part_path.exists() else -1
        # When upgrading a resumed single-stream file to multi-chunk, part_size may be < total_bytes
        reuse_chunks = self._chunks_valid_for_file(saved_chunks, total_bytes, part_size)
        if not reuse_chunks and saved_chunks and 0 < part_size < total_bytes:
            # Allow upgraded contiguous-prefix saved_chunks created by _download_http
            first_ch = next((c for c in saved_chunks if int(c.get("start", -1)) == 0), saved_chunks[0])
            if self._chunks_valid_for_file(saved_chunks, total_bytes, total_bytes) and first_ch.get("current", 0) == part_size:
                reuse_chunks = True
        if reuse_chunks:
            chunks = saved_chunks
        else:
            chunks = []
            step = total_bytes // num_chunks
            for idx in range(num_chunks):
                start = idx * step
                end = (total_bytes - 1) if idx == num_chunks - 1 else (start + step - 1)
                chunks.append({"id": idx, "start": start, "end": end, "current": start})
            with self._lock:
                it_init = self._items.get(download_id)
                if it_init:
                    it_init.chunks = chunks
                    self.db.upsert_download(it_init)
            self._emit_update(force=True)

        initial_done = sum(c["current"] - c["start"] for c in chunks)
        part_path.parent.mkdir(parents=True, exist_ok=True)
        if cancel_ev.is_set():
            raise _DownloadCancelled()
        fd: int | None = None
        try:
            fd = os.open(str(part_path), os.O_CREAT | os.O_RDWR | _O_BINARY, 0o644)
            _fast_preallocate(fd, total_bytes)
        except Exception:
            if not reuse_chunks:
                if fd is not None:
                    try:
                        os.ftruncate(fd, 0)
                    except OSError:
                        pass
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                    fd = None
                try:
                    _safe_unlink(part_path)
                except OSError:
                    pass
                with self._lock:
                    it_cl = self._items.get(download_id)
                    if it_cl:
                        it_cl.chunks = []
                        it_cl.downloaded_bytes = 0
                        self.db.upsert_download(it_cl)
            elif fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            raise
        try:

            chunk_lock = threading.Lock()
            io_fallback_lock = threading.Lock()
            meter = SpeedMeter()
            last_persist = [time.monotonic()]
            last_quota_flush = [time.monotonic()]
            worker_errors: list[Exception] = []
            mc_head_buf = bytearray()
            mc_head_done = [False]
            mc_tail_ready = [False]
            mc_tail_done = [False]
            downshift_ev = threading.Event()
            downshift_meta: dict[str, Any] = {"status_code": 0, "preserve_range": True}
            abort_ev = threading.Event()
            monitor_stop = threading.Event()
            fallback_host = host_key or (urlparse(url).hostname or "").lower() or "http"

            active_ids_init = [i for i in range(len(chunks)) if chunks[i]["current"] <= chunks[i]["end"]]
            pre_bisected = False
            while reuse_chunks and len(active_ids_init) < num_chunks:
                new_init_c = _try_bisect_straggler(chunks)
                if new_init_c is None:
                    break
                active_ids_init.append(new_init_c)
                pre_bisected = True
            if pre_bisected:
                with self._lock:
                    it_pb = self._items.get(download_id)
                    if it_pb:
                        it_pb.chunks = [dict(ch) for ch in chunks]
                        self.db.upsert_download(it_pb)
            initial_workers = active_ids_init[: max(1, num_chunks)]
            pending_queue: deque[int] = deque(active_ids_init[len(initial_workers) :])
            alive_workers: set[int] = set(initial_workers)
            claimed_chunks: dict[int, int] = {w_id: w_id for w_id in initial_workers}
            work_cond = threading.Condition(chunk_lock)
            in_flight_end: dict[int, int] = {}
            healthy_workers: set[int] = set()
            ever_healthy: set[int] = set()
            peak_healthy = [0]
            rejected_workers: set[int] = set()
            hit_concurrency_cap = [False]
            range_proven_persisted = [False]
            first_206_ev = threading.Event()
            all_rejected_ev = threading.Event()
            active_initial = len(initial_workers)
            base_hdrs, eff_cookies = merge_cookie_header_into_jar(
                self._http_headers(url, extra_headers), cookies, url
            )
            mc_pool_limits = httpx.Limits(
                max_connections=max(8, num_chunks * 2),
                max_keepalive_connections=max(4, num_chunks),
                keepalive_expiry=30.0,
            )

            def chunk_stop() -> bool:
                return should_stop() or downshift_ev.is_set() or abort_ev.is_set()

            def _persist_bisected_chunks_mc(snap_chunks: list[dict[str, int]], done_now: int) -> None:
                now_b = time.monotonic()
                bps_b = 0.0
                eta_b = 0
                should_persist = False
                with self._lock:
                    it_b = self._items.get(download_id)
                    if it_b and it_b.status == "downloading" and not (monitor_stop.is_set() or chunk_stop()):
                        it_b.chunks = snap_chunks
                        it_b.downloaded_bytes = done_now
                        bps_b = float(it_b.speed_bps or 0.0)
                        eta_b = int(it_b.eta_seconds or 0)
                        last_persist[0] = now_b
                        should_persist = True
                if not should_persist:
                    return
                try:
                    self.db.update_download_progress(
                        download_id,
                        total_bytes=total_bytes,
                        downloaded_bytes=done_now,
                        speed_bps=bps_b,
                        eta_seconds=eta_b,
                        chunks=snap_chunks,
                    )
                except Exception:
                    pass

            def _maybe_check_mc_tail() -> None:
                with chunk_lock:
                    if mc_tail_done[0] or not mc_tail_ready[0] or chunks[0]["current"] < min(8192, total_bytes):
                        return
                    mc_tail_done[0] = True
                try:
                    head_sample = _pread_bytes(fd, min(8192, total_bytes), 0, fallback_lock=io_fallback_lock)
                    tail_len = min(65536, total_bytes)
                    tail_sample = _pread_bytes(fd, tail_len, max(0, total_bytes - tail_len), fallback_lock=io_fallback_lock)
                    self._check_incoming_archive_bytes(
                        download_id, head_sample, tail_bytes=tail_sample, total_bytes=total_bytes
                    )
                except OSError:
                    pass

            def download_chunk(worker_id: int) -> None:
                chunk_idx: int | None = worker_id
                try:
                    with make_http_client(
                        proxy_url=proxy_url,
                        local_address=local_address,
                        target_url=url,
                        follow_redirects=True,
                        timeout=httpx.Timeout(30.0, connect=10.0),
                        limits=mc_pool_limits,
                        cookies=eff_cookies,
                    ) as client:
                        while chunk_idx is not None and not chunk_stop():
                            with chunk_lock:
                                c = chunks[chunk_idx]
                            attempt = 0
                            steal_retry = 0
                            sole_retry = 0
                            yielded_chunk = False

                            def _yield_chunk_to_survivors() -> bool:
                                assert chunk_idx is not None
                                with chunk_lock:
                                    can_y = bool(ever_healthy) and len(alive_workers - {worker_id}) > 0
                                    if not can_y:
                                        return False
                                    claimed_chunks.pop(worker_id, None)
                                    pending_queue.append(chunk_idx)
                                    hit_concurrency_cap[0] = True
                                    alive_workers.discard(worker_id)
                                try:
                                    client.close()
                                except Exception:
                                    pass
                                with chunk_lock:
                                    work_cond.notify_all()
                                return True

                            while True:
                                with chunk_lock:
                                    pos = c["current"]
                                    end = c["end"]
                                if pos > end or chunk_stop():
                                    break
                                headers = dict(base_hdrs)
                                headers["Range"] = f"bytes={pos}-{end}"
                                if if_range_val and reuse_chunks:
                                    headers["If-Range"] = if_range_val
                                marked_healthy = False
                                try:
                                    with client.stream("GET", url, headers=headers) as resp:
                                        apply_stream_tcp_nodelay(resp)
                                        if resp.status_code == 509 or (
                                            resp.status_code == 429 and (resp.headers.get("retry-after") or resp.headers.get("x-mega-time-left"))
                                        ):
                                            hdrs = dict(resp.headers)
                                            wait_s, exact_hdr = parse_retry_after_header(hdrs)
                                            if resp.status_code == 429 and exact_hdr and wait_s < 60:
                                                if chunk_idx >= num_chunks and _yield_chunk_to_survivors():
                                                    yielded_chunk = True
                                                    return
                                                if attempt < 2:
                                                    attempt += 1
                                                    self._sleep_interruptible(float(wait_s), chunk_stop)
                                                    continue
                                                if _yield_chunk_to_survivors():
                                                    yielded_chunk = True
                                                    return
                                            raise _QuotaCooldownError(
                                                wait_s,
                                                fallback_host,
                                                f"Host quota / rate limit reached (HTTP {resp.status_code})",
                                                exact=exact_hdr,
                                            )
                                        if resp.status_code in (503, 429, 403, 502, 410) and num_chunks > 1:
                                            with chunk_lock:
                                                was_self_healthy = worker_id in ever_healthy
                                                sole_survivor_ok = bool(ever_healthy) and len(alive_workers - {worker_id}) == 0
                                            max_steal_retries = 2 if sole_survivor_ok else 1
                                            if (was_self_healthy or sole_survivor_ok) and steal_retry < max_steal_retries and not chunk_stop():
                                                steal_retry += 1
                                                self._sleep_interruptible(0.08 * steal_retry, chunk_stop)
                                                continue
                                            with chunk_lock:
                                                already_ok = bool(ever_healthy)
                                                other_alive = len(alive_workers - {worker_id}) > 0
                                                if not already_ok:
                                                    rejected_workers.add(worker_id)
                                                    if len(rejected_workers) >= max(1, active_initial):
                                                        all_rejected_ev.set()
                                            if not already_ok and other_alive:
                                                deadline_w = time.monotonic() + 0.35
                                                while time.monotonic() < deadline_w and not (
                                                    first_206_ev.is_set() or all_rejected_ev.is_set() or chunk_stop()
                                                ):
                                                    time.sleep(0.01)
                                            if _yield_chunk_to_survivors():
                                                yielded_chunk = True
                                                return
                                            with chunk_lock:
                                                now_sole = bool(ever_healthy) and len(alive_workers - {worker_id}) == 0
                                            if now_sole and sole_retry < 2 and not chunk_stop():
                                                sole_retry += 1
                                                self._sleep_interruptible(0.10 * sole_retry, chunk_stop)
                                                continue
                                            with chunk_lock:
                                                if not downshift_ev.is_set():
                                                    downshift_meta["status_code"] = resp.status_code
                                                    downshift_meta["preserve_range"] = True
                                                    downshift_ev.set()
                                                work_cond.notify_all()
                                            return
                                        if resp.status_code == 200 and num_chunks > 1 and (
                                            pos > 0 or end < (total_bytes - 1) or (if_range_val and reuse_chunks)
                                        ):
                                            with chunk_lock:
                                                if not downshift_ev.is_set():
                                                    downshift_meta["status_code"] = 200
                                                    is_if_range_200 = bool(if_range_val and reuse_chunks)
                                                    downshift_meta["if_range_mismatch"] = is_if_range_200
                                                    downshift_meta["preserve_range"] = is_if_range_200
                                                    if is_if_range_200:
                                                        cl_new = (resp.headers.get("content-length") or "").strip()
                                                        if cl_new.isdigit() and int(cl_new) > 0:
                                                            downshift_meta["new_total_bytes"] = int(cl_new)
                                                        new_et = (resp.headers.get("etag") or "").strip()
                                                        new_lm = (resp.headers.get("last-modified") or "").strip()
                                                        if new_et and not new_et.startswith("W/"):
                                                            downshift_meta["new_etag"] = new_et
                                                        if new_lm:
                                                            downshift_meta["new_last_modified"] = new_lm
                                                    downshift_ev.set()
                                                work_cond.notify_all()
                                            return
                                        if resp.status_code == 407 and proxy_url:
                                            raise httpx.ProxyError("HTTP 407 Proxy Authentication Required")
                                        if resp.status_code in (400, 401, 404, 410, 451):
                                            raise _PermanentHttpError(f"HTTP {resp.status_code} on chunk {chunk_idx}")
                                        if resp.status_code not in (200, 206):
                                            raise RuntimeError(f"HTTP {resp.status_code} on chunk {chunk_idx}")
                                        if resp.status_code == 206:
                                            cr = resp.headers.get("content-range") or ""
                                            m_cr = re.match(r"bytes\s+(\d+)-[^/]*(?:/(\d+|\*))?", cr, re.IGNORECASE)
                                            if m_cr:
                                                cr_tot = int(m_cr.group(2)) if (m_cr.group(2) and m_cr.group(2).isdigit()) else 0
                                                if cr_tot > 0 and total_bytes > 0 and cr_tot != total_bytes:
                                                    with chunk_lock:
                                                        if not downshift_ev.is_set():
                                                            downshift_meta["status_code"] = 206
                                                            downshift_meta["if_range_mismatch"] = True
                                                            downshift_meta["preserve_range"] = True
                                                            downshift_meta["new_total_bytes"] = cr_tot
                                                            new_et = (resp.headers.get("etag") or "").strip()
                                                            new_lm = (resp.headers.get("last-modified") or "").strip()
                                                            if new_et and not new_et.startswith("W/"):
                                                                downshift_meta["new_etag"] = new_et
                                                            if new_lm:
                                                                downshift_meta["new_last_modified"] = new_lm
                                                            downshift_ev.set()
                                                        work_cond.notify_all()
                                                    return
                                                if int(m_cr.group(1)) != pos:
                                                    with chunk_lock:
                                                        if not downshift_ev.is_set():
                                                            downshift_meta["status_code"] = 206
                                                            downshift_meta["preserve_range"] = False
                                                            downshift_ev.set()
                                                        work_cond.notify_all()
                                                    return
                                        if expect_file:
                                            ctype = (resp.headers.get("content-type") or "").lower()
                                            cdisp = (resp.headers.get("content-disposition") or "").lower()
                                            if "text/html" in ctype and "attachment" not in cdisp:
                                                raise _HtmlResponseError(
                                                    "Host returned a webpage instead of the file (login, quota, or verification gate) — click 'Verify in App' to download."
                                                )
                                        if resp.status_code == 206:
                                            need_persist_sr = False
                                            with chunk_lock:
                                                healthy_workers.add(worker_id)
                                                ever_healthy.add(worker_id)
                                                peak_healthy[0] = max(peak_healthy[0], len(healthy_workers))
                                                first_206_ev.set()
                                                if not range_proven_persisted[0]:
                                                    range_proven_persisted[0] = True
                                                    need_persist_sr = True
                                            if need_persist_sr:
                                                with self._lock:
                                                    it_sr = self._items.get(download_id)
                                                    if it_sr and not it_sr.supports_range:
                                                        it_sr.supports_range = True
                                            marked_healthy = True
                                        skip_bytes = pos if resp.status_code == 200 else 0
                                        wbuf = bytearray()
                                        last_flush = time.monotonic()

                                        def _flush_mc() -> bool:
                                            nonlocal pos, end, last_flush
                                            if not wbuf:
                                                with chunk_lock:
                                                    end = c["end"]
                                                return pos > end
                                            with chunk_lock:
                                                cur_end = c["end"]
                                                end = cur_end
                                                rem_now = (cur_end - pos) + 1
                                                if rem_now <= 0:
                                                    wbuf.clear()
                                                    return True
                                                to_write = bytes(wbuf[:rem_now]) if len(wbuf) > rem_now else bytes(wbuf)
                                                wbuf.clear()
                                                in_flight_end[chunk_idx] = pos + len(to_write)
                                            try:
                                                _pwrite_all(fd, to_write, pos, fallback_lock=io_fallback_lock)
                                            except Exception:
                                                with chunk_lock:
                                                    in_flight_end.pop(chunk_idx, None)
                                                raise
                                            prev_pos = pos
                                            pos += len(to_write)
                                            last_flush = time.monotonic()

                                            if chunk_idx == 0 and not mc_head_done[0] and prev_pos < 8192:
                                                if prev_pos == len(mc_head_buf):
                                                    mc_head_buf.extend(to_write[: max(0, 8192 - len(mc_head_buf))])
                                                    if len(mc_head_buf) >= 64:
                                                        res_enc = self._check_incoming_archive_bytes(
                                                            download_id, bytes(mc_head_buf), total_bytes=total_bytes
                                                        )
                                                        if res_enc is not None or len(mc_head_buf) >= 8192:
                                                            mc_head_done[0] = True
                                                else:
                                                    mc_head_done[0] = True

                                            with chunk_lock:
                                                c["current"] = pos
                                                in_flight_end.pop(chunk_idx, None)
                                                meter.record(len(to_write), last_flush)
                                                end = c["end"]
                                            if chunk_idx == 0 and pos >= min(8192, total_bytes) and mc_tail_ready[0] and not mc_tail_done[0]:
                                                _maybe_check_mc_tail()
                                            return pos > end

                                        def _rem_budget_mc() -> int:
                                            with chunk_lock:
                                                cur_e = c["end"]
                                            return max(0, (cur_e - (pos + len(wbuf) - skip_bytes)) + 1)

                                        try:
                                            for data in self._iter_http_stream(
                                                resp,
                                                chunk_stop,
                                                initial_offset=max(0, pos - c["start"]),
                                                remaining_fn=_rem_budget_mc,
                                            ):
                                                if not data:
                                                    continue
                                                if chunk_stop():
                                                    _flush_mc()
                                                    return
                                                if skip_bytes > 0:
                                                    if len(data) <= skip_bytes:
                                                        skip_bytes -= len(data)
                                                        continue
                                                    data = data[skip_bytes:]
                                                    skip_bytes = 0

                                                with chunk_lock:
                                                    end = c["end"]
                                                remaining = (end - (pos + len(wbuf))) + 1
                                                if remaining <= 0:
                                                    _flush_mc()
                                                    break
                                                if len(data) > remaining:
                                                    data = data[:remaining]
                                                if not data:
                                                    _flush_mc()
                                                    break

                                                self._limiter.consume(len(data), chunk_stop)
                                                if chunk_stop():
                                                    _flush_mc()
                                                    return

                                                wbuf.extend(data)
                                                flush_thresh = self._limiter.effective_flush_bytes(
                                                    max(0, pos - c["start"]) + len(wbuf)
                                                )
                                                if (
                                                    len(wbuf) >= flush_thresh
                                                    or (time.monotonic() - last_flush) >= 0.1
                                                    or (pos + len(wbuf)) > end
                                                ):
                                                    if _flush_mc():
                                                        break
                                            _flush_mc()
                                        finally:
                                            if wbuf:
                                                _flush_mc()
                                    with chunk_lock:
                                        end = c["end"]
                                    if pos <= end and not chunk_stop():
                                        raise RuntimeError(
                                            f"Incomplete chunk {chunk_idx} ({pos - c['start']} / {end - c['start'] + 1} bytes)"
                                        )
                                    if end == total_bytes - 1 and pos > end and not mc_tail_done[0]:
                                        mc_tail_ready[0] = True
                                        _maybe_check_mc_tail()
                                    break
                                except (
                                    _QuotaCooldownError,
                                    _HtmlResponseError,
                                    _PermanentHttpError,
                                    _InsufficientDiskSpaceError,
                                    httpx.ProxyError,
                                ):
                                    abort_ev.set()
                                    with chunk_lock:
                                        work_cond.notify_all()
                                    raise
                                except httpx.TransportError as c_exc:
                                    with chunk_lock:
                                        has_any_healthy = bool(ever_healthy)
                                        was_self_ok_c = worker_id in ever_healthy
                                    if (
                                        isinstance(c_exc, (httpx.ConnectError, httpx.ConnectTimeout))
                                        and (proxy_url or local_address)
                                        and not has_any_healthy
                                    ):
                                        abort_ev.set()
                                        with chunk_lock:
                                            work_cond.notify_all()
                                        raise c_exc
                                    if has_any_healthy and not marked_healthy and not chunk_stop():
                                        if was_self_ok_c and steal_retry < 1:
                                            steal_retry += 1
                                            self._sleep_interruptible(0.08, chunk_stop)
                                            continue
                                        if _yield_chunk_to_survivors():
                                            yielded_chunk = True
                                            return
                                    attempt += 1
                                    if chunk_stop() or attempt > MAX_CHUNK_RETRIES:
                                        if _yield_chunk_to_survivors():
                                            yielded_chunk = True
                                            return
                                        abort_ev.set()
                                        with chunk_lock:
                                            work_cond.notify_all()
                                        raise c_exc
                                    self._sleep_interruptible(float(attempt), chunk_stop)
                                except Exception as exc:
                                    attempt += 1
                                    if chunk_stop() or attempt > MAX_CHUNK_RETRIES:
                                        if _yield_chunk_to_survivors():
                                            yielded_chunk = True
                                            return
                                        abort_ev.set()
                                        with chunk_lock:
                                            work_cond.notify_all()
                                        raise exc
                                    self._sleep_interruptible(float(attempt), chunk_stop)
                                finally:
                                    if marked_healthy:
                                        with chunk_lock:
                                            healthy_workers.discard(worker_id)

                            if yielded_chunk or chunk_stop():
                                return
                            bisect_snap_mc: list[dict[str, int]] | None = None
                            bisect_done_mc = 0
                            with chunk_lock:
                                claimed_chunks.pop(worker_id, None)
                                work_cond.notify_all()
                                while True:
                                    if chunk_stop():
                                        chunk_idx = None
                                        alive_workers.discard(worker_id)
                                        work_cond.notify_all()
                                        break
                                    if pending_queue:
                                        chunk_idx = pending_queue.popleft()
                                        claimed_chunks[worker_id] = chunk_idx
                                        break
                                    next_bisect: int | None = None
                                    if not hit_concurrency_cap[0] and not downshift_ev.is_set() and not abort_ev.is_set():
                                        next_bisect = _try_bisect_straggler(chunks, in_flight_end=in_flight_end)
                                    if next_bisect is not None:
                                        chunk_idx = next_bisect
                                        claimed_chunks[worker_id] = chunk_idx
                                        bisect_snap_mc = [dict(ch) for ch in chunks]
                                        bisect_done_mc = sum(ch["current"] - ch["start"] for ch in chunks)
                                        break
                                    # Stay parked as backup while peer stealers finish/establish their claimed chunks
                                    if claimed_chunks and (worker_id in ever_healthy):
                                        work_cond.wait(timeout=0.1)
                                        continue
                                    chunk_idx = None
                                    alive_workers.discard(worker_id)
                                    work_cond.notify_all()
                                    break
                            if bisect_snap_mc is not None:
                                _persist_bisected_chunks_mc(bisect_snap_mc, bisect_done_mc)
                finally:
                    with chunk_lock:
                        claimed_chunks.pop(worker_id, None)
                        alive_workers.discard(worker_id)
                        work_cond.notify_all()

            last_recorded = [initial_done]

            def monitor_progress() -> None:
                while not (monitor_stop.is_set() or should_stop() or downshift_ev.is_set()):
                    now = time.monotonic()
                    with chunk_lock:
                        bps = meter.sample(now)
                        total_done = sum(c["current"] - c["start"] for c in chunks)
                        snapshot_chunks = [dict(c) for c in chunks]
                    delta_q = total_done - last_recorded[0]
                    if host_key and delta_q > 0 and (delta_q >= QUOTA_FLUSH_BYTES or (now - last_quota_flush[0]) >= 5.0):
                        self.quotas.record_transfer(host_key, delta_q)
                        last_recorded[0] = total_done
                        last_quota_flush[0] = now
                    remaining = max(0, total_bytes - total_done)
                    eta = int(remaining / bps) if bps > 1 else 0
                    persist_mc: tuple[int, int, float, int, list[dict[str, int]]] | None = None
                    with self._lock:
                        self._last_progress_ts[download_id] = now
                        it = self._items.get(download_id)
                        if it and it.status == "downloading" and not (monitor_stop.is_set() or should_stop() or downshift_ev.is_set()):
                            it.downloaded_bytes = total_done
                            it.speed_bps = bps
                            it.eta_seconds = eta
                            it.chunks = snapshot_chunks
                            if now - last_persist[0] >= 1.5:
                                last_persist[0] = now
                                persist_mc = (it.total_bytes, total_done, bps, eta, snapshot_chunks)
                    if persist_mc is not None:
                        self.db.update_download_progress(
                            download_id,
                            total_bytes=persist_mc[0],
                            downloaded_bytes=persist_mc[1],
                            speed_bps=persist_mc[2],
                            eta_seconds=persist_mc[3],
                            chunks=persist_mc[4],
                        )
                    self._emit_update()
                    if total_done >= total_bytes:
                        break
                    time.sleep(0.2)

            monitor = threading.Thread(target=monitor_progress, daemon=True)
            monitor.start()

            try:
                if initial_workers:
                    with ThreadPoolExecutor(max_workers=len(initial_workers)) as pool:
                        futures = [pool.submit(download_chunk, i) for i in initial_workers]
                        for f in futures:
                            try:
                                f.result()
                            except Exception as exc:
                                worker_errors.append(exc)
                                abort_ev.set()
            finally:
                monitor_stop.set()
                monitor.join(timeout=1.5)

            final_done = sum(c["current"] - c["start"] for c in chunks)
            if host_key and final_done > last_recorded[0]:
                self.quotas.record_transfer(host_key, final_done - last_recorded[0])
            with self._lock:
                it = self._items.get(download_id)
                if it:
                    it.chunks = [dict(c) for c in chunks]
                    it.downloaded_bytes = final_done
                    self.db.upsert_download(it)

            # Prioritize quota cooldown and proxy errors over downshift so rate-limited/dead routes fail over cleanly
            for werr in worker_errors:
                if isinstance(werr, (_QuotaCooldownError, httpx.ProxyError)) and not cancel_ev.is_set():
                    raise werr
            if downshift_ev.is_set() and not cancel_ev.is_set() and not pause_ev.is_set() and not self._stop_manager.is_set():
                ds = _DownshiftToSingleStream()
                ds.status_code = int(downshift_meta.get("status_code") or 0)  # type: ignore[attr-defined]
                ds.preserve_range = bool(downshift_meta.get("preserve_range", True))  # type: ignore[attr-defined]
                ds.if_range_mismatch = bool(downshift_meta.get("if_range_mismatch", False))  # type: ignore[attr-defined]
                ds.new_total_bytes = int(downshift_meta.get("new_total_bytes") or 0)  # type: ignore[attr-defined]
                ds.new_etag = str(downshift_meta.get("new_etag") or "")  # type: ignore[attr-defined]
                ds.new_last_modified = str(downshift_meta.get("new_last_modified") or "")  # type: ignore[attr-defined]
                raise ds

            if worker_errors and not cancel_ev.is_set():
                raise worker_errors[0]
            if not should_stop() and final_done < total_bytes:
                raise RuntimeError(
                    f"Incomplete multi-chunk transfer ({final_done} / {total_bytes} bytes received)"
                )
            if hit_concurrency_cap[0] and peak_healthy[0] >= 1:
                self._record_runtime_host_cap(
                    (host_key, (urlparse(url).hostname or "").lower()),
                    peak_healthy[0],
                )
        finally:
            os.close(fd)

    def _run_stream_first_dynamic_http(
        self,
        download_id: str,
        orig_url: str,
        url: str,
        extra_headers: dict[str, str],
        save_dir: Path,
        part_path: Path,
        max_chunks: int,
        pause_ev: threading.Event,
        cancel_ev: threading.Event,
        should_stop: Callable[[], bool],
        *,
        host_key: str = "",
        cookies: Any = None,
        expect_file: bool = False,
        refresh_url_cb: Callable[[], tuple[str, dict[str, str]] | None] | None = None,
        prefer_cffi_first: bool = False,
        proxy_url: str | None = None,
        local_address: str | None = None,
    ) -> tuple[Any, ...] | None:
        """Stream-First dynamic multi-chunk engine:
        1. Opens Connection 0 with ONE virgin GET from byte 0 (zero HEAD / pre-flight probes,
           so single-use tokens can never be burned).
        2. While Connection 0 streams, probes Connection 1 on the tail range.
        3. If Connection 1 proves HTTP 206, dynamically partitions the remaining bytes across up to
           `max_chunks` workers with per-worker work-stealing and straggler tail-bisection.
        4. If Connection 1 is rejected (503/429/403/200/HTML), Connection 1 exits silently while
           Connection 0 completes the entire file uninterrupted and caches a 15-min cap of 1.
        """
        max_chunks = max(1, min(MAX_CHUNKS_PER_DOWNLOAD, int(max_chunks or 1)))
        part_path.parent.mkdir(parents=True, exist_ok=True)
        attempt = 0
        burst_429_retries = 0
        url_refreshed = False
        cd_applied = [False]
        initial_existing = part_path.stat().st_size if (part_path.exists() and supports_range) else 0
        fallback_host = host_key or (urlparse(url).hostname or "").lower() or "http"

        raw_hdrs0, eff_cookies = merge_cookie_header_into_jar(
            self._http_headers(url, extra_headers), cookies, url
        )

        with make_http_client(
            proxy_url=proxy_url,
            local_address=local_address,
            target_url=url,
            follow_redirects=True,
            timeout=httpx.Timeout(30.0, connect=10.0),
            cookies=eff_cookies,
        ) as client0:
            while True:
                if cancel_ev.is_set():
                    raise _DownloadCancelled()
                if pause_ev.is_set() or self._stop_manager.is_set():
                    raise _DownloadPaused()

                req_headers = self._http_headers(url, extra_headers)
                req_headers_no_ck, cur_cookies = merge_cookie_header_into_jar(req_headers, cookies, url)
                if cur_cookies is not None and cur_cookies is not eff_cookies:
                    try:
                        client0.cookies.update(cur_cookies)
                    except Exception:
                        pass
                try:
                    with client0.stream("GET", url, headers=req_headers_no_ck) as resp0:
                        apply_stream_tcp_nodelay(resp0)
                        if resp0.status_code == 509:
                            hdrs = dict(resp0.headers)
                            wait_s, exact_hdr = parse_retry_after_header(hdrs)
                            raise _QuotaCooldownError(
                                wait_s,
                                fallback_host,
                                f"Host quota / rate limit reached (HTTP {resp0.status_code})",
                                exact=exact_hdr,
                            )
                        if resp0.status_code == 429:
                            hdrs = dict(resp0.headers)
                            wait_s, exact_hdr = parse_retry_after_header(hdrs)
                            if exact_hdr and wait_s < 60 and burst_429_retries < 2:
                                burst_429_retries += 1
                                self._sleep_interruptible(float(wait_s), should_stop)
                                continue
                            if not exact_hdr and burst_429_retries < 1 and str(getattr(self.settings, "proxy_mode", "off")) == "off":
                                burst_429_retries += 1
                                self._sleep_interruptible(3.0, should_stop)
                                continue
                            cd_wait = wait_s if exact_hdr else 300
                            raise _QuotaCooldownError(
                                cd_wait,
                                fallback_host,
                                "Host rate limit reached (HTTP 429)",
                                exact=exact_hdr,
                            )

                        def _run_cffi_403() -> tuple[bool, Path]:
                            quota_buf = [0]
                            try:
                                return self._try_curl_cffi_stream(
                                    download_id,
                                    url,
                                    req_headers,
                                    part_path,
                                    0,
                                    should_stop,
                                    host_key,
                                    expect_file,
                                    quota_buf,
                                    cd_applied,
                                    cookies=cookies,
                                    proxy_url=proxy_url,
                                    local_address=local_address,
                                )
                            finally:
                                if quota_buf[0] > 0 and host_key:
                                    self.quotas.record_transfer(host_key, quota_buf[0])

                        if resp0.status_code == 403 and prefer_cffi_first:
                            try:
                                cffi_ok, part_path = _run_cffi_403()
                            except RuntimeError:
                                with self._lock:
                                    part_path = self._active_part_paths.get(download_id) or part_path
                                if part_path.exists() and part_path.stat().st_size > 0:
                                    return ("single_stream", url, extra_headers, part_path, True)
                                raise
                            if cffi_ok:
                                return None
                        if resp0.status_code in (403, 410) and not url_refreshed and refresh_url_cb is not None:
                            refreshed_pair = refresh_url_cb()
                            if refreshed_pair:
                                url, extra_headers = refreshed_pair
                                url_refreshed = True
                                continue
                        if resp0.status_code == 403 and not prefer_cffi_first:
                            try:
                                cffi_ok, part_path = _run_cffi_403()
                            except RuntimeError:
                                with self._lock:
                                    part_path = self._active_part_paths.get(download_id) or part_path
                                if part_path.exists() and part_path.stat().st_size > 0:
                                    return ("single_stream", url, extra_headers, part_path, True)
                                raise
                            if cffi_ok:
                                return None
                        if resp0.status_code == 407 and proxy_url:
                            raise httpx.ProxyError("HTTP 407 Proxy Authentication Required")
                        if resp0.status_code in (400, 401, 403, 404, 410, 451):
                            raise _PermanentHttpError(f"HTTP {resp0.status_code} while downloading")
                        if resp0.status_code >= 400:
                            raise RuntimeError(f"HTTP {resp0.status_code} while downloading")

                        raw_cdisp = resp0.headers.get("content-disposition") or ""
                        if expect_file:
                            ctype = (resp0.headers.get("content-type") or "").lower()
                            if "text/html" in ctype and "attachment" not in raw_cdisp.lower():
                                raise _HtmlResponseError(
                                    "Host returned a webpage instead of the file (login, quota, or verification gate) — click 'Verify in App' to download."
                                )

                        stream_url = str(resp0.url) or url
                        raw_clen = (resp0.headers.get("content-length") or "").strip()
                        total_bytes = int(raw_clen) if raw_clen.isdigit() else 0
                        if total_bytes == 0 and resp0.status_code == 206:
                            cr0 = resp0.headers.get("content-range") or ""
                            if "/" in cr0:
                                tot_part = cr0.rsplit("/", 1)[-1].strip()
                                if tot_part.isdigit():
                                    total_bytes = int(tot_part)

                        ar_low = (resp0.headers.get("accept-ranges") or "").lower()
                        resp_etag = (resp0.headers.get("etag") or "").strip()
                        resp_lm = (resp0.headers.get("last-modified") or "").strip()
                        cd_name = parse_content_disposition(raw_cdisp)

                        with self._lock:
                            it_meta = self._items.get(download_id)
                            if it_meta:
                                it_meta.resolved_url = stream_url
                                if total_bytes > 0:
                                    it_meta.total_bytes = total_bytes
                                if "bytes" in ar_low or resp0.status_code == 206:
                                    it_meta.supports_range = True
                                if resp_etag and not resp_etag.startswith("W/"):
                                    it_meta.etag = resp_etag
                                if resp_lm:
                                    it_meta.last_modified = resp_lm
                                if cd_name and not cd_applied[0]:
                                    reserved = self._reserved_filenames(save_dir, download_id)
                                    unique = _unique_target_path(save_dir, cd_name, reserved=reserved)
                                    it_meta.filename = unique.name
                                    it_meta.category = infer_category(unique.name)
                                    part_path = Path(f"{unique}.aetherpart")
                                    self._active_part_paths[download_id] = part_path
                                    cd_applied[0] = True
                                self.db.upsert_download(it_meta)

                        if total_bytes > 0:
                            _ensure_disk_space(save_dir, total_bytes)

                        prem_mc = bool(getattr(self.settings, "premium_multi_chunk", False))
                        is_strict_host = not prem_mc and (
                            (host_key or "").lower() in SINGLE_CONNECTION_HOSTS
                            or any(
                                _host_matches_token((urlparse(u).hostname or "").lower(), tok)
                                for u in (orig_url, stream_url)
                                for tok in SINGLE_CONNECTION_HOSTS
                            )
                        )
                        ar_allows_probe = ("bytes" in ar_low) if is_strict_host else ("none" not in ar_low)
                        can_probe = (
                            max_chunks > 1
                            and total_bytes >= CHUNK_THRESHOLD_BYTES
                            and resp0.status_code == 200
                            and ar_allows_probe
                        )

                        fd = os.open(str(part_path), os.O_CREAT | os.O_RDWR | os.O_TRUNC | _O_BINARY, 0o644)
                        fd_closed = [False]
                        state_lock = threading.Lock()
                        io_fallback_lock = threading.Lock()
                        meter = SpeedMeter()
                        chunks: list[dict[str, int]] = [
                            {"id": 0, "start": 0, "end": (total_bytes - 1) if total_bytes > 0 else (1 << 62), "current": 0}
                        ]
                        multi_active = [False]
                        probe_rejected = [False]
                        conn0_done = threading.Event()
                        probe_settled_ev = threading.Event()
                        abort_ev = threading.Event()
                        monitor_stop = threading.Event()
                        worker_errors: list[Exception] = []
                        spawned_threads: list[threading.Thread] = []
                        pending_queue: deque[int] = deque()
                        alive_stealers: set[int] = {0}
                        claimed_chunks: dict[int, int] = {0: 0}
                        work_cond = threading.Condition(state_lock)
                        in_flight_end: dict[int, int] = {}
                        healthy_workers: set[int] = {0}
                        peak_healthy = [1]
                        hit_concurrency_cap = [False]
                        head_buf = bytearray()
                        head_checked = [False]
                        tail_ready = [False]
                        tail_checked = [False]
                        last_recorded = [0]
                        last_persist = [time.monotonic()]
                        last_quota_flush = [time.monotonic()]
                        stream_dom = (urlparse(stream_url).hostname or "").lower()
                        orig_dom = (urlparse(orig_url).hostname or "").lower()
                        cap_keys = (host_key, stream_dom) if stream_dom else (host_key, orig_dom)
                        probe_client_ref: list[httpx.Client | None] = [None]
                        stream_hdrs_no_ck, stream_cookies = merge_cookie_header_into_jar(
                            self._http_headers(stream_url, extra_headers), cur_cookies, stream_url
                        )
                        sf_pool_limits = httpx.Limits(
                            max_connections=max(8, max_chunks * 2),
                            max_keepalive_connections=max(4, max_chunks),
                            keepalive_expiry=30.0,
                        )

                        def worker_stop() -> bool:
                            return should_stop() or abort_ev.is_set()

                        def _persist_bisected_chunks_sf(snap_chunks: list[dict[str, int]], done_now: int) -> None:
                            now_b = time.monotonic()
                            bps_b = 0.0
                            eta_b = 0
                            should_persist = False
                            with self._lock:
                                it_b = self._items.get(download_id)
                                if it_b and it_b.status == "downloading" and not (monitor_stop.is_set() or worker_stop()):
                                    it_b.chunks = snap_chunks
                                    it_b.downloaded_bytes = done_now
                                    bps_b = float(it_b.speed_bps or 0.0)
                                    eta_b = int(it_b.eta_seconds or 0)
                                    last_persist[0] = now_b
                                    should_persist = True
                            if not should_persist:
                                return
                            try:
                                self.db.update_download_progress(
                                    download_id,
                                    total_bytes=total_bytes,
                                    downloaded_bytes=done_now,
                                    speed_bps=bps_b,
                                    eta_seconds=eta_b,
                                    chunks=snap_chunks,
                                )
                            except Exception:
                                pass

                        def _check_tail_archive() -> None:
                            if tail_checked[0] or total_bytes <= 0:
                                return
                            with state_lock:
                                if tail_checked[0] or not tail_ready[0] or chunks[0]["current"] < min(8192, total_bytes):
                                    return
                                tail_checked[0] = True
                            try:
                                head_sample = _pread_bytes(fd, min(8192, total_bytes), 0, fallback_lock=io_fallback_lock)
                                tail_len = min(65536, total_bytes)
                                tail_sample = _pread_bytes(
                                    fd, tail_len, max(0, total_bytes - tail_len), fallback_lock=io_fallback_lock
                                )
                                self._check_incoming_archive_bytes(
                                    download_id, head_sample, tail_bytes=tail_sample, total_bytes=total_bytes
                                )
                            except OSError:
                                pass

                        def _steal_range_worker(
                            worker_id: int,
                            initial_chunk_idx: int | None,
                            initially_healthy: bool = False,
                        ) -> None:
                            c_idx = initial_chunk_idx
                            was_self_ok = initially_healthy or (worker_id == 0)
                            cli_w: httpx.Client | None = None

                            def _acquire_next_chunk_sf() -> int | None:
                                bisect_snap_w: list[dict[str, int]] | None = None
                                bisect_done_w = 0
                                next_idx: int | None = None
                                with state_lock:
                                    claimed_chunks.pop(worker_id, None)
                                    work_cond.notify_all()
                                    while True:
                                        if worker_stop():
                                            alive_stealers.discard(worker_id)
                                            work_cond.notify_all()
                                            break
                                        if pending_queue:
                                            next_idx = pending_queue.popleft()
                                            claimed_chunks[worker_id] = next_idx
                                            break
                                        cand_bisect: int | None = None
                                        if not hit_concurrency_cap[0] and not probe_rejected[0]:
                                            cand_bisect = _try_bisect_straggler(chunks, in_flight_end=in_flight_end)
                                        if cand_bisect is not None:
                                            next_idx = cand_bisect
                                            claimed_chunks[worker_id] = next_idx
                                            bisect_snap_w = [dict(ch) for ch in chunks]
                                            bisect_done_w = sum(ch["current"] - ch["start"] for ch in chunks)
                                            break
                                        if claimed_chunks and was_self_ok:
                                            work_cond.wait(timeout=0.1)
                                            continue
                                        alive_stealers.discard(worker_id)
                                        work_cond.notify_all()
                                        break
                                if bisect_snap_w is not None:
                                    _persist_bisected_chunks_sf(bisect_snap_w, bisect_done_w)
                                return next_idx

                            def _yield_chunk_sf(active_idx: int) -> bool:
                                nonlocal cli_w
                                with state_lock:
                                    can_yield_w = len(alive_stealers - {worker_id}) > 0
                                    if not can_yield_w:
                                        return False
                                    claimed_chunks.pop(worker_id, None)
                                    pending_queue.append(active_idx)
                                    hit_concurrency_cap[0] = True
                                    alive_stealers.discard(worker_id)
                                if cli_w is not None:
                                    try:
                                        cli_w.close()
                                    except Exception:
                                        pass
                                    cli_w = None
                                with state_lock:
                                    work_cond.notify_all()
                                return True

                            try:
                                if c_idx is None:
                                    c_idx = _acquire_next_chunk_sf()
                                while c_idx is not None and not worker_stop():
                                    if cli_w is None:
                                        cli_w = make_http_client(
                                            proxy_url=proxy_url,
                                            local_address=local_address,
                                            target_url=stream_url,
                                            follow_redirects=True,
                                            timeout=httpx.Timeout(30.0, connect=10.0),
                                            limits=sf_pool_limits,
                                            cookies=stream_cookies,
                                        )
                                    with state_lock:
                                        c = chunks[c_idx]
                                        claimed_chunks[worker_id] = c_idx
                                    attempt_w = 0
                                    steal_retry_w = 0
                                    sole_retry_w = 0
                                    yielded = False
                                    while True:
                                        with state_lock:
                                            pos = c["current"]
                                            end = c["end"]
                                        if pos > end or worker_stop():
                                            break
                                        hdrs_w = dict(stream_hdrs_no_ck)
                                        hdrs_w["Range"] = f"bytes={pos}-{end}"
                                        marked = False
                                        try:
                                            with cli_w.stream("GET", stream_url, headers=hdrs_w) as r_w:
                                                apply_stream_tcp_nodelay(r_w)
                                                if r_w.status_code == 509 or (
                                                    r_w.status_code == 429
                                                    and (r_w.headers.get("retry-after") or r_w.headers.get("x-mega-time-left"))
                                                ):
                                                    wait_s, exact_hdr = parse_retry_after_header(dict(r_w.headers))
                                                    if r_w.status_code == 429 and exact_hdr and wait_s < 60:
                                                        if _yield_chunk_sf(c_idx):
                                                            yielded = True
                                                            return
                                                        if attempt_w < 2:
                                                            attempt_w += 1
                                                            self._sleep_interruptible(float(wait_s), worker_stop)
                                                            continue
                                                    raise _QuotaCooldownError(
                                                        wait_s,
                                                        fallback_host,
                                                        f"Host quota / rate limit reached (HTTP {r_w.status_code})",
                                                        exact=exact_hdr,
                                                    )
                                                if r_w.status_code == 407 and proxy_url:
                                                    raise httpx.ProxyError("Proxy authentication required (HTTP 407)")
                                                if r_w.status_code in (503, 429, 403, 502):
                                                    with state_lock:
                                                        sole_survivor_sf = len(alive_stealers - {worker_id}) == 0
                                                    max_sr_w = 2 if sole_survivor_sf else 1
                                                    if (was_self_ok or sole_survivor_sf) and steal_retry_w < max_sr_w and not worker_stop():
                                                        steal_retry_w += 1
                                                        self._sleep_interruptible(0.08 * steal_retry_w, worker_stop)
                                                        continue
                                                    if _yield_chunk_sf(c_idx):
                                                        yielded = True
                                                        return
                                                    with state_lock:
                                                        now_sole_sf = len(alive_stealers - {worker_id}) == 0
                                                    if now_sole_sf and sole_retry_w < 2 and not worker_stop():
                                                        sole_retry_w += 1
                                                        self._sleep_interruptible(0.10 * sole_retry_w, worker_stop)
                                                        continue
                                                    raise RuntimeError(f"HTTP {r_w.status_code} on dynamic chunk {c_idx}")
                                                if r_w.status_code == 410 and refresh_url_cb is not None:
                                                    raise RuntimeError(f"HTTP 410 on dynamic chunk {c_idx}")
                                                if r_w.status_code in (400, 401, 404, 410, 451):
                                                    raise _PermanentHttpError(f"HTTP {r_w.status_code} on dynamic chunk {c_idx}")
                                                if r_w.status_code != 206:
                                                    raise RuntimeError(f"HTTP {r_w.status_code} on dynamic chunk {c_idx}")
                                                cr_w = r_w.headers.get("content-range") or ""
                                                m_cr = re.match(r"bytes\s+(\d+)-[^/]*(?:/(\d+|\*))?", cr_w, re.IGNORECASE)
                                                if m_cr:
                                                    if int(m_cr.group(1)) != pos:
                                                        raise RuntimeError(f"Content-Range mismatch on chunk {c_idx}")
                                                    cr_w_tot = int(m_cr.group(2)) if (m_cr.group(2) and m_cr.group(2).isdigit()) else 0
                                                    if cr_w_tot > 0 and total_bytes > 0 and cr_w_tot != total_bytes:
                                                        raise RuntimeError(
                                                            f"Content-Range total mismatch on chunk {c_idx} ({cr_w_tot} != {total_bytes})"
                                                        )
                                                if expect_file:
                                                    ct_w = (r_w.headers.get("content-type") or "").lower()
                                                    cd_w = (r_w.headers.get("content-disposition") or "").lower()
                                                    if "text/html" in ct_w and "attachment" not in cd_w:
                                                        raise _HtmlResponseError(
                                                            "Host returned a webpage instead of the file — click 'Verify in App' to download."
                                                        )
                                                was_self_ok = True
                                                with state_lock:
                                                    healthy_workers.add(worker_id)
                                                    peak_healthy[0] = max(peak_healthy[0], len(healthy_workers))
                                                marked = True
                                                wbuf_w = bytearray()
                                                last_flush_w = time.monotonic()

                                                def _flush_w() -> bool:
                                                    nonlocal pos, end, last_flush_w
                                                    if not wbuf_w:
                                                        with state_lock:
                                                            end = c["end"]
                                                        return pos > end
                                                    with state_lock:
                                                        cur_end_w = c["end"]
                                                        end = cur_end_w
                                                        rem_now = (cur_end_w - pos) + 1
                                                        if rem_now <= 0:
                                                            wbuf_w.clear()
                                                            return True
                                                        to_write = bytes(wbuf_w[:rem_now]) if len(wbuf_w) > rem_now else bytes(wbuf_w)
                                                        wbuf_w.clear()
                                                        in_flight_end[c_idx] = pos + len(to_write)
                                                    try:
                                                        _pwrite_all(fd, to_write, pos, fallback_lock=io_fallback_lock)
                                                    except Exception:
                                                        with state_lock:
                                                            in_flight_end.pop(c_idx, None)
                                                        raise
                                                    pos += len(to_write)
                                                    last_flush_w = time.monotonic()
                                                    with state_lock:
                                                        c["current"] = pos
                                                        in_flight_end.pop(c_idx, None)
                                                        meter.record(len(to_write), last_flush_w)
                                                        end = c["end"]
                                                    return pos > end

                                                def _rem_budget_w() -> int:
                                                    with state_lock:
                                                        cur_e = c["end"]
                                                    return max(0, (cur_e - (pos + len(wbuf_w))) + 1)

                                                try:
                                                    for data_w in self._iter_http_stream(
                                                        r_w,
                                                        worker_stop,
                                                        initial_offset=max(0, pos - c["start"]),
                                                        remaining_fn=_rem_budget_w,
                                                    ):
                                                        if not data_w:
                                                            continue
                                                        if worker_stop():
                                                            _flush_w()
                                                            return
                                                        with state_lock:
                                                            end = c["end"]
                                                        rem_w = (end - (pos + len(wbuf_w))) + 1
                                                        if rem_w <= 0:
                                                            _flush_w()
                                                            break
                                                        if len(data_w) > rem_w:
                                                            data_w = data_w[:rem_w]
                                                        if not data_w:
                                                            _flush_w()
                                                            break
                                                        self._limiter.consume(len(data_w), worker_stop)
                                                        if worker_stop():
                                                            _flush_w()
                                                            return
                                                        wbuf_w.extend(data_w)
                                                        if (
                                                            len(wbuf_w) >= self._limiter.effective_flush_bytes(
                                                                max(0, pos - c["start"]) + len(wbuf_w)
                                                            )
                                                            or (time.monotonic() - last_flush_w) >= 0.1
                                                            or (pos + len(wbuf_w)) > end
                                                        ):
                                                            if _flush_w():
                                                                break
                                                    _flush_w()
                                                finally:
                                                    if wbuf_w:
                                                        _flush_w()
                                            with state_lock:
                                                end = c["end"]
                                            if pos <= end and not worker_stop():
                                                raise RuntimeError(
                                                    f"Incomplete dynamic chunk {c_idx} ({pos - c['start']} / {end - c['start'] + 1} bytes)"
                                                )
                                            if end == total_bytes - 1 and pos > end:
                                                tail_ready[0] = True
                                                _check_tail_archive()
                                            break
                                        except (
                                            _QuotaCooldownError,
                                            _HtmlResponseError,
                                            _PermanentHttpError,
                                            _InsufficientDiskSpaceError,
                                            httpx.ProxyError,
                                        ) as fatal_w:
                                            with state_lock:
                                                worker_errors.append(fatal_w)
                                                abort_ev.set()
                                                work_cond.notify_all()
                                            return
                                        except httpx.TransportError as c_exc_w:
                                            if not marked and not worker_stop():
                                                if was_self_ok and steal_retry_w < 1:
                                                    steal_retry_w += 1
                                                    self._sleep_interruptible(0.08, worker_stop)
                                                    continue
                                                if _yield_chunk_sf(c_idx):
                                                    yielded = True
                                                    return
                                            attempt_w += 1
                                            if worker_stop() or attempt_w > MAX_CHUNK_RETRIES:
                                                if _yield_chunk_sf(c_idx):
                                                    yielded = True
                                                    return
                                                with state_lock:
                                                    worker_errors.append(c_exc_w)
                                                    abort_ev.set()
                                                    work_cond.notify_all()
                                                return
                                            self._sleep_interruptible(float(attempt_w), worker_stop)
                                        except Exception as exc_w:
                                            attempt_w += 1
                                            if worker_stop() or attempt_w > MAX_CHUNK_RETRIES:
                                                if _yield_chunk_sf(c_idx):
                                                    yielded = True
                                                    return
                                                with state_lock:
                                                    worker_errors.append(exc_w)
                                                    abort_ev.set()
                                                    work_cond.notify_all()
                                                return
                                            self._sleep_interruptible(float(attempt_w), worker_stop)
                                        finally:
                                            if marked:
                                                with state_lock:
                                                    healthy_workers.discard(worker_id)

                                    if yielded or worker_stop():
                                        return
                                    c_idx = _acquire_next_chunk_sf()
                            finally:
                                if cli_w is not None:
                                    try:
                                        cli_w.close()
                                    except Exception:
                                        pass
                                with state_lock:
                                    claimed_chunks.pop(worker_id, None)
                                    alive_stealers.discard(worker_id)
                                    work_cond.notify_all()

                        def _probe_and_scale() -> None:
                            probe_len = max(65536, total_bytes // max_chunks)
                            last_start = (
                                total_bytes // 2
                                if max_chunks == 2
                                else max(total_bytes // 2, total_bytes - probe_len)
                            )
                            hdrs_p = dict(stream_hdrs_no_ck)
                            hdrs_p["Range"] = f"bytes={last_start}-{total_bytes - 1}"
                            assigned_tail_id: int | None = None
                            try:
                                with make_http_client(
                                    proxy_url=proxy_url,
                                    local_address=local_address,
                                    target_url=stream_url,
                                    follow_redirects=True,
                                    timeout=httpx.Timeout(12.0, connect=5.0),
                                    cookies=stream_cookies,
                                ) as cli_p:
                                    probe_client_ref[0] = cli_p
                                    with cli_p.stream("GET", stream_url, headers=hdrs_p) as r_p:
                                        apply_stream_tcp_nodelay(r_p)
                                        valid_206 = False
                                        if r_p.status_code == 206:
                                            cr_p = r_p.headers.get("content-range") or ""
                                            m_p = re.match(r"bytes\s+(\d+)-(\d+)/(\d+|\*)", cr_p, re.IGNORECASE)
                                            ct_p = (r_p.headers.get("content-type") or "").lower()
                                            cd_p = (r_p.headers.get("content-disposition") or "").lower()
                                            is_html_p = expect_file and "text/html" in ct_p and "attachment" not in cd_p
                                            if m_p and not is_html_p:
                                                cr_start = int(m_p.group(1))
                                                cr_tot = m_p.group(3)
                                                tot_ok = (cr_tot == "*") or (int(cr_tot) == total_bytes)
                                                if cr_start == last_start and tot_ok:
                                                    valid_206 = True

                                        if not valid_206:
                                            probe_rejected[0] = True
                                            self._record_runtime_host_cap(cap_keys, 1)
                                            probe_settled_ev.set()
                                            return

                                        # 206 proven! Persist tentative chunks (using strictly flushed written_pos0) BEFORE preallocating
                                        # OUTSIDE state_lock so FAT32/exFAT/FUSE zero-fill never stalls Connection 0 or risks zero holes.
                                        with state_lock:
                                            written_pos0 = chunks[0]["current"]
                                            pre_pos0 = max(written_pos0, in_flight_end.get(0, 0))
                                            if conn0_done.is_set() or worker_stop() or pre_pos0 >= last_start - 65536:
                                                probe_settled_ev.set()
                                                return
                                            pre_chunks = [
                                                {"id": 0, "start": 0, "end": last_start - 1, "current": written_pos0},
                                                {"id": 1, "start": last_start, "end": total_bytes - 1, "current": last_start},
                                            ]
                                        with self._lock:
                                            it_pre = self._items.get(download_id)
                                            if it_pre:
                                                it_pre.supports_range = True
                                                it_pre.chunks = pre_chunks
                                                self.db.upsert_download(it_pre)
                                        _fast_preallocate(fd, total_bytes)

                                        # Atomically re-verify runway and partition [pos0, last_start - 1] + last_chunk
                                        middle_ids: list[int] = []
                                        with state_lock:
                                            pos0_now = max(chunks[0]["current"], in_flight_end.get(0, 0))
                                            if conn0_done.is_set() or worker_stop() or pos0_now >= last_start - 65536:
                                                probe_settled_ev.set()
                                                return
                                            rem_front = last_start - pos0_now
                                            min_front = 131072 if total_bytes < 4 * 1024 * 1024 else 512 * 1024
                                            n_front = max(1, min(max_chunks - 1, rem_front // min_front))
                                            step_f = rem_front // n_front
                                            split_0_end = (last_start - 1) if n_front == 1 else (pos0_now + step_f - 1)
                                            chunks[0]["end"] = split_0_end
                                            cursor = split_0_end + 1
                                            for m_idx in range(1, n_front):
                                                m_end = (last_start - 1) if m_idx == n_front - 1 else (cursor + step_f - 1)
                                                chunks.append({"id": m_idx, "start": cursor, "end": m_end, "current": cursor})
                                                middle_ids.append(m_idx)
                                                cursor = m_end + 1
                                            tail_id = len(chunks)
                                            assigned_tail_id = tail_id
                                            chunks.append(
                                                {"id": tail_id, "start": last_start, "end": total_bytes - 1, "current": last_start}
                                            )
                                            multi_active[0] = True
                                            alive_stealers.add(tail_id)
                                            claimed_chunks[tail_id] = tail_id
                                            for m_id in middle_ids:
                                                alive_stealers.add(m_id)
                                                claimed_chunks[m_id] = m_id
                                            healthy_workers.add(tail_id)
                                            peak_healthy[0] = max(peak_healthy[0], len(healthy_workers))
                                            snap_init = [dict(ch) for ch in chunks]

                                        with self._lock:
                                            it_up = self._items.get(download_id)
                                            if it_up:
                                                it_up.supports_range = True
                                                it_up.chunks = snap_init
                                                self.db.upsert_download(it_up)
                                        self._emit_update(force=True)
                                        probe_settled_ev.set()

                                        # Launch middle workers in parallel
                                        for m_idx in middle_ids:
                                            t_mid = threading.Thread(
                                                target=_steal_range_worker,
                                                args=(m_idx, m_idx),
                                                daemon=True,
                                            )
                                            try:
                                                t_mid.start()
                                                with state_lock:
                                                    spawned_threads.append(t_mid)
                                            except Exception:
                                                with state_lock:
                                                    claimed_chunks.pop(m_idx, None)
                                                    pending_queue.append(m_idx)
                                                    alive_stealers.discard(m_idx)
                                                    work_cond.notify_all()

                                        # Reuse this already-open 206 stream for the tail chunk
                                        tail_c = chunks[tail_id]
                                        pos_p = last_start
                                        end_p = total_bytes - 1
                                        wbuf_p = bytearray()
                                        last_flush_p = time.monotonic()

                                        def _flush_p() -> bool:
                                            nonlocal pos_p, end_p, last_flush_p
                                            if not wbuf_p:
                                                with state_lock:
                                                    end_p = tail_c["end"]
                                                return pos_p > end_p
                                            with state_lock:
                                                cur_end_p = tail_c["end"]
                                                end_p = cur_end_p
                                                rem_now = (cur_end_p - pos_p) + 1
                                                if rem_now <= 0:
                                                    wbuf_p.clear()
                                                    return True
                                                to_write = bytes(wbuf_p[:rem_now]) if len(wbuf_p) > rem_now else bytes(wbuf_p)
                                                wbuf_p.clear()
                                                in_flight_end[tail_id] = pos_p + len(to_write)
                                            try:
                                                _pwrite_all(fd, to_write, pos_p, fallback_lock=io_fallback_lock)
                                            except Exception:
                                                with state_lock:
                                                    in_flight_end.pop(tail_id, None)
                                                raise
                                            pos_p += len(to_write)
                                            last_flush_p = time.monotonic()
                                            with state_lock:
                                                tail_c["current"] = pos_p
                                                in_flight_end.pop(tail_id, None)
                                                meter.record(len(to_write), last_flush_p)
                                                end_p = tail_c["end"]
                                            return pos_p > end_p

                                        def _rem_budget_p() -> int:
                                            with state_lock:
                                                cur_e = tail_c["end"]
                                            return max(0, (cur_e - (pos_p + len(wbuf_p))) + 1)

                                        try:
                                            for data_p in self._iter_http_stream(
                                                r_p,
                                                worker_stop,
                                                initial_offset=max(0, pos_p - last_start),
                                                remaining_fn=_rem_budget_p,
                                            ):
                                                if not data_p:
                                                    continue
                                                if worker_stop():
                                                    _flush_p()
                                                    return
                                                with state_lock:
                                                    end_p = tail_c["end"]
                                                rem_p = (end_p - (pos_p + len(wbuf_p))) + 1
                                                if rem_p <= 0:
                                                    _flush_p()
                                                    break
                                                if len(data_p) > rem_p:
                                                    data_p = data_p[:rem_p]
                                                if not data_p:
                                                    _flush_p()
                                                    break
                                                self._limiter.consume(len(data_p), worker_stop)
                                                if worker_stop():
                                                    _flush_p()
                                                    return
                                                wbuf_p.extend(data_p)
                                                if (
                                                    len(wbuf_p) >= self._limiter.effective_flush_bytes(
                                                        max(0, pos_p - last_start) + len(wbuf_p)
                                                    )
                                                    or (time.monotonic() - last_flush_p) >= 0.1
                                                    or (pos_p + len(wbuf_p)) > end_p
                                                ):
                                                    if _flush_p():
                                                        break
                                            _flush_p()
                                        finally:
                                            if wbuf_p:
                                                _flush_p()
                                            with state_lock:
                                                healthy_workers.discard(tail_id)

                                # Close probe stream & client BEFORE retrying or stealing so we never hold an extra server socket!
                                if multi_active[0] and assigned_tail_id is not None and not worker_stop():
                                    tail_id_post = assigned_tail_id
                                    with state_lock:
                                        end_p_post = chunks[tail_id_post]["end"]
                                        pos_p_post = chunks[tail_id_post]["current"]
                                    if pos_p_post <= end_p_post:
                                        _steal_range_worker(tail_id_post, tail_id_post, initially_healthy=True)
                                    else:
                                        if end_p_post == total_bytes - 1 and pos_p_post > end_p_post:
                                            tail_ready[0] = True
                                            _check_tail_archive()
                                        _steal_range_worker(tail_id_post, None, initially_healthy=True)
                            except _InsufficientDiskSpaceError as d_exc:
                                with state_lock:
                                    worker_errors.append(d_exc)
                                    abort_ev.set()
                                    work_cond.notify_all()
                                probe_settled_ev.set()
                            except Exception as p_exc:
                                if not multi_active[0]:
                                    probe_rejected[0] = True
                                    # Do not poison host cap to 1 on user pause/cancel, conn0 completion, or transient timeout
                                    if not worker_stop() and not conn0_done.is_set() and not isinstance(p_exc, httpx.TimeoutException):
                                        self._record_runtime_host_cap(cap_keys, 1)
                                    probe_settled_ev.set()
                                elif assigned_tail_id is not None:
                                    # Tail stream broke after multi_active was already established: retry via range worker
                                    with state_lock:
                                        tail_rem = chunks[assigned_tail_id]["current"] <= chunks[assigned_tail_id]["end"]
                                    if tail_rem and not worker_stop():
                                        _steal_range_worker(assigned_tail_id, assigned_tail_id, initially_healthy=True)
                            finally:
                                probe_client_ref[0] = None
                                if multi_active[0] and assigned_tail_id is not None:
                                    with state_lock:
                                        claimed_chunks.pop(assigned_tail_id, None)
                                        alive_stealers.discard(assigned_tail_id)
                                        work_cond.notify_all()

                        def monitor_progress() -> None:
                            while not (monitor_stop.is_set() or worker_stop()):
                                now = time.monotonic()
                                with state_lock:
                                    bps = meter.sample(now)
                                    is_mc = multi_active[0]
                                    total_done = sum(c["current"] - c["start"] for c in chunks)
                                    snap_ch = [dict(c) for c in chunks] if is_mc else []
                                delta_q = total_done - last_recorded[0]
                                if host_key and delta_q > 0 and (
                                    delta_q >= QUOTA_FLUSH_BYTES or (now - last_quota_flush[0]) >= 5.0
                                ):
                                    self.quotas.record_transfer(host_key, delta_q)
                                    last_recorded[0] = total_done
                                    last_quota_flush[0] = now
                                eta = int((total_bytes - total_done) / bps) if (total_bytes > total_done and bps > 1) else 0
                                persist_sf: tuple[int, int, float, int, list[dict[str, int]] | None] | None = None
                                with self._lock:
                                    self._last_progress_ts[download_id] = now
                                    it_m = self._items.get(download_id)
                                    if it_m and it_m.status == "downloading" and not (monitor_stop.is_set() or worker_stop()):
                                        it_m.downloaded_bytes = total_done
                                        if total_bytes > 0:
                                            it_m.total_bytes = total_bytes
                                        it_m.speed_bps = bps
                                        it_m.eta_seconds = eta
                                        if is_mc:
                                            it_m.chunks = snap_ch
                                        if now - last_persist[0] >= 1.5:
                                            last_persist[0] = now
                                            persist_sf = (
                                                it_m.total_bytes,
                                                total_done,
                                                bps,
                                                eta,
                                                snap_ch if is_mc else None,
                                            )
                                if persist_sf is not None:
                                    self.db.update_download_progress(
                                        download_id,
                                        total_bytes=persist_sf[0],
                                        downloaded_bytes=persist_sf[1],
                                        speed_bps=persist_sf[2],
                                        eta_seconds=persist_sf[3],
                                        chunks=persist_sf[4],
                                    )
                                self._emit_update()
                                if total_bytes > 0 and total_done >= total_bytes:
                                    break
                                time.sleep(0.2)

                        try:
                            monitor = threading.Thread(target=monitor_progress, daemon=True)
                            monitor.start()
                            probe_thread: threading.Thread | None = None
                            if can_probe:
                                probe_thread = threading.Thread(target=_probe_and_scale, daemon=True)
                                probe_thread.start()
                        except Exception:
                            monitor_stop.set()
                            abort_ev.set()
                            if not fd_closed[0]:
                                fd_closed[0] = True
                                os.close(fd)
                            raise

                        conn0_err: Exception | None = None
                        pos0 = 0
                        waited_probe = False
                        wbuf0 = bytearray()
                        last_flush0 = time.monotonic()

                        def _flush0() -> bool:
                            nonlocal pos0, last_flush0
                            if not wbuf0:
                                with state_lock:
                                    return pos0 > chunks[0]["end"]
                            with state_lock:
                                cur_end0 = chunks[0]["end"]
                                rem_now = (cur_end0 - pos0) + 1
                                if rem_now <= 0:
                                    wbuf0.clear()
                                    return True
                                to_write = bytes(wbuf0[:rem_now]) if len(wbuf0) > rem_now else bytes(wbuf0)
                                wbuf0.clear()
                                in_flight_end[0] = pos0 + len(to_write)
                            try:
                                _pwrite_all(fd, to_write, pos0, fallback_lock=io_fallback_lock)
                            except Exception:
                                with state_lock:
                                    in_flight_end.pop(0, None)
                                raise
                            prev_pos0 = pos0
                            pos0 += len(to_write)
                            last_flush0 = time.monotonic()
                            if not head_checked[0] and prev_pos0 < 8192:
                                head_buf.extend(to_write[: max(0, 8192 - len(head_buf))])
                                if len(head_buf) >= 64:
                                    res_enc = self._check_incoming_archive_bytes(
                                        download_id, bytes(head_buf), total_bytes=total_bytes
                                    )
                                    if res_enc is not None or len(head_buf) >= 8192:
                                        head_checked[0] = True
                            with state_lock:
                                chunks[0]["current"] = pos0
                                in_flight_end.pop(0, None)
                                meter.record(len(to_write), last_flush0)
                                cur_end0 = chunks[0]["end"]
                            if pos0 >= min(8192, total_bytes) and tail_ready[0] and not tail_checked[0]:
                                _check_tail_archive()
                            return pos0 > cur_end0

                        def _rem_budget_0() -> int:
                            with state_lock:
                                cur_e0 = chunks[0]["end"]
                            return max(0, (cur_e0 - (pos0 + len(wbuf0))) + 1)

                        try:
                            try:
                                first_cap0 = HTTP_SLICE_THROTTLED if (can_probe and total_bytes < 8 * 1024 * 1024) else 0
                                for data0 in self._iter_http_stream(
                                    resp0,
                                    worker_stop,
                                    initial_offset=0,
                                    first_slice_cap=first_cap0,
                                    remaining_fn=_rem_budget_0,
                                ):
                                    if not data0:
                                        continue
                                    if worker_stop():
                                        _flush0()
                                        break
                                    with state_lock:
                                        cur_end0 = chunks[0]["end"]
                                    rem0 = (cur_end0 - (pos0 + len(wbuf0))) + 1
                                    if rem0 <= 0:
                                        _flush0()
                                        break
                                    if len(data0) > rem0:
                                        data0 = data0[:rem0]
                                    self._limiter.consume(len(data0), worker_stop)
                                    if worker_stop():
                                        _flush0()
                                        break
                                    wbuf0.extend(data0)
                                    # Brief 50ms yield on small files (<8 MiB) so fast/local servers split cleanly before conn0 finishes
                                    need_probe_wait = can_probe and not waited_probe and total_bytes < 8 * 1024 * 1024 and (pos0 + len(wbuf0)) >= 65536
                                    if (
                                        need_probe_wait
                                        or len(wbuf0) >= self._limiter.effective_flush_bytes(pos0 + len(wbuf0))
                                        or (time.monotonic() - last_flush0) >= 0.1
                                        or (pos0 + len(wbuf0)) > cur_end0
                                    ):
                                        if _flush0():
                                            break
                                        if need_probe_wait:
                                            waited_probe = True
                                            probe_settled_ev.wait(timeout=0.45 if os.name == "nt" else 0.05)
                                _flush0()
                            except Exception as exc0:
                                if wbuf0:
                                    _flush0()
                                conn0_err = exc0
                            finally:
                                # Close resp0 & client0 IMMEDIATELY so Connection 0 releases its server slot and pooled sockets
                                # before stealing chunks or waiting for peer workers.
                                try:
                                    resp0.close()
                                except Exception:
                                    pass
                                try:
                                    client0.close()
                                except Exception:
                                    pass
                                conn0_done.set()
                                with state_lock:
                                    healthy_workers.discard(0)
                                    mc_was_active = multi_active[0]
                                # If conn0 finished the whole file while probe is still hung/tarpitted, abort the probe client immediately
                                if not mc_was_active and probe_client_ref[0] is not None:
                                    try:
                                        probe_client_ref[0].close()
                                    except Exception:
                                        pass

                            # If Connection 0 finished its slice in multi-chunk mode, help steal, bisect, or rescue stragglers
                            if multi_active[0] and not worker_stop():
                                with state_lock:
                                    end0_now = chunks[0]["end"]
                                if conn0_err is not None or pos0 <= end0_now:
                                    _steal_range_worker(0, 0, initially_healthy=True)
                                    conn0_err = None
                                else:
                                    _steal_range_worker(0, None, initially_healthy=True)
                            else:
                                with state_lock:
                                    claimed_chunks.pop(0, None)
                                    alive_stealers.discard(0)
                                    work_cond.notify_all()

                            # Wait for probe & all spawned middle workers before closing fd
                            if probe_thread is not None:
                                probe_thread.join()
                            while True:
                                with state_lock:
                                    pending_threads = [t for t in spawned_threads if t.is_alive()]
                                if not pending_threads:
                                    break
                                for t_w in pending_threads:
                                    t_w.join(timeout=0.5)
                        finally:
                            monitor_stop.set()
                            monitor.join(timeout=1.5)
                            if not multi_active[0] and total_bytes > 0 and pos0 >= total_bytes:
                                tail_ready[0] = True
                                _check_tail_archive()
                            with state_lock:
                                final_done = sum(c["current"] - c["start"] for c in chunks)
                                is_mc_final = multi_active[0]
                                final_chunks = [dict(c) for c in chunks] if is_mc_final else []
                            if host_key and final_done > last_recorded[0]:
                                self.quotas.record_transfer(host_key, final_done - last_recorded[0])
                            # CRITICAL: Truncate preallocated file on disk BEFORE clearing chunks in SQLite so SIGKILL
                            # between the two can NEVER leave chunks=[] alongside a full-size zero-filled .aetherpart!
                            if not is_mc_final:
                                try:
                                    if os.fstat(fd).st_size != final_done:
                                        os.ftruncate(fd, final_done)
                                except OSError:
                                    pass
                            if not fd_closed[0]:
                                fd_closed[0] = True
                                os.close(fd)
                            if (
                                not is_mc_final
                                and final_done == 0
                                and (should_stop() or conn0_err is not None or bool(worker_errors))
                            ):
                                try:
                                    _safe_unlink(part_path)
                                except OSError:
                                    pass
                            with self._lock:
                                it_fin = self._items.get(download_id)
                                if it_fin:
                                    it_fin.downloaded_bytes = final_done
                                    if total_bytes > 0:
                                        it_fin.total_bytes = total_bytes
                                    it_fin.chunks = final_chunks
                                    self.db.upsert_download(it_fin)

                        if cancel_ev.is_set():
                            raise _DownloadCancelled()
                        if pause_ev.is_set() or self._stop_manager.is_set():
                            raise _DownloadPaused()

                        for werr in worker_errors:
                            if isinstance(werr, (_QuotaCooldownError, _InsufficientDiskSpaceError, httpx.ProxyError)):
                                raise werr
                        if worker_errors:
                            if multi_active[0] and total_bytes > 0 and not any(
                                isinstance(
                                    e,
                                    (
                                        _QuotaCooldownError,
                                        _HtmlResponseError,
                                        _PermanentHttpError,
                                        _InsufficientDiskSpaceError,
                                        httpx.ProxyError,
                                    ),
                                )
                                for e in worker_errors
                            ):
                                return (
                                    "multi_chunk",
                                    stream_url,
                                    extra_headers,
                                    part_path,
                                    total_bytes,
                                    min(max_chunks, max(2, len(final_chunks))),
                                )
                            raise worker_errors[0]

                        if not multi_active[0] and (
                            conn0_err is not None or (total_bytes > 0 and final_done < total_bytes)
                        ):
                            if probe_rejected[0]:
                                self._record_runtime_host_cap(cap_keys, 1)
                            return (
                                "single_stream",
                                stream_url,
                                extra_headers,
                                part_path,
                                ("bytes" in ar_low),
                            )

                        if multi_active[0] and total_bytes > 0 and final_done < total_bytes:
                            return (
                                "multi_chunk",
                                stream_url,
                                extra_headers,
                                part_path,
                                total_bytes,
                                min(max_chunks, max(2, len(final_chunks))),
                            )
                        if multi_active[0] and hit_concurrency_cap[0] and peak_healthy[0] >= 1:
                            self._record_runtime_host_cap(cap_keys, peak_healthy[0])
                        return None
                except (
                    _DownloadCancelled,
                    _DownloadPaused,
                    _QuotaCooldownError,
                    _HtmlResponseError,
                    _PermanentHttpError,
                    _InsufficientDiskSpaceError,
                    httpx.ProxyError,
                ):
                    raise
                except (httpx.ConnectError, httpx.ConnectTimeout) as c_exc:
                    if proxy_url or local_address:
                        raise c_exc
                    attempt += 1
                    if should_stop() or attempt > MAX_CHUNK_RETRIES:
                        raise c_exc
                    self._sleep_interruptible(float(attempt * 1.5), should_stop)
                except Exception as exc:
                    attempt += 1
                    if should_stop() or attempt > MAX_CHUNK_RETRIES:
                        raise exc
                    self._sleep_interruptible(float(attempt * 1.5), should_stop)

    def _consume_single_stream_chunks(
        self,
        download_id: str,
        chunk_iter: Any,
        part_path: Path,
        append_mode: bool,
        written_start: int,
        expected_total: int,
        should_stop: Callable[[], bool],
        host_key: str,
        quota_buf: list[int],
    ) -> int:
        mode = "ab" if append_mode else "wb"
        written = written_start
        meter = SpeedMeter()
        last_persist = time.monotonic()
        last_ui_tick = 0.0
        last_quota_flush = time.monotonic()
        head_buf = bytearray()
        enc_checked = written_start > 0
        wbuf = bytearray()
        last_flush = time.monotonic()

        def _flush_ss(fp_obj: Any, force_ui: bool = False) -> None:
            nonlocal written, last_flush, last_ui_tick, last_persist, last_quota_flush, enc_checked
            n = len(wbuf)
            if n > 0:
                raw_bytes = bytes(wbuf)
                wbuf.clear()
                fp_obj.write(raw_bytes)
                written += n
                if not enc_checked:
                    head_buf.extend(raw_bytes[: max(0, 8192 - len(head_buf))])
                    if len(head_buf) >= 64:
                        res_enc = self._check_incoming_archive_bytes(
                            download_id, bytes(head_buf), total_bytes=expected_total
                        )
                        if res_enc is not None or len(head_buf) >= 8192:
                            enc_checked = True
            now = time.monotonic()
            last_flush = now
            if n > 0:
                meter.record(n, now)
                if host_key:
                    quota_buf[0] += n
                    if quota_buf[0] >= QUOTA_FLUSH_BYTES or (now - last_quota_flush) >= 5.0:
                        self.quotas.record_transfer(host_key, quota_buf[0])
                        quota_buf[0] = 0
                        last_quota_flush = now
            if not force_ui and (now - last_ui_tick) < 0.1:
                return
            last_ui_tick = now
            bps = meter.sample(now)
            eta = int((expected_total - written) / bps) if (expected_total > written and bps > 1) else 0
            persist_ss: tuple[int, int, float, int] | None = None
            with self._lock:
                self._last_progress_ts[download_id] = now
                it = self._items.get(download_id)
                if it:
                    it.downloaded_bytes = written
                    if expected_total > 0:
                        it.total_bytes = expected_total
                    if it.status == "downloading" and not should_stop():
                        it.speed_bps = bps
                        it.eta_seconds = eta
                        if now - last_persist >= 1.5:
                            last_persist = now
                            persist_ss = (it.total_bytes, written, bps, eta)
            if persist_ss is not None:
                self.db.update_download_progress(
                    download_id,
                    total_bytes=persist_ss[0],
                    downloaded_bytes=persist_ss[1],
                    speed_bps=persist_ss[2],
                    eta_seconds=persist_ss[3],
                )
            self._emit_update()

        with open(part_path, mode, buffering=1024 * 1024) as fp:
            try:
                for data in chunk_iter:
                    if not data:
                        continue
                    if should_stop():
                        _flush_ss(fp, force_ui=True)
                        break
                    self._limiter.consume(len(data), should_stop)
                    if should_stop():
                        _flush_ss(fp, force_ui=True)
                        break
                    wbuf.extend(data)
                    if len(wbuf) >= self._limiter.effective_flush_bytes(written + len(wbuf)) or (time.monotonic() - last_flush) >= 0.1:
                        _flush_ss(fp, force_ui=False)
                _flush_ss(fp, force_ui=True)
            finally:
                if wbuf:
                    _flush_ss(fp, force_ui=True)
        return written

    def _try_curl_cffi_stream(
        self,
        download_id: str,
        url: str,
        req_headers: dict[str, str],
        part_path: Path,
        existing: int,
        should_stop: Callable[[], bool],
        host_key: str,
        expect_file: bool,
        quota_buf: list[int],
        cd_applied: list[bool],
        cookies: Any = None,
        proxy_url: str | None = None,
        local_address: str | None = None,
    ) -> tuple[bool, Path]:
        clean_local = str(local_address or "").strip()
        norm_cffi_proxy = normalize_proxy_url(proxy_url)
        try:
            import curl_cffi  # type: ignore[import-not-found]
            from curl_cffi import requests as curl_requests  # type: ignore[import-not-found]
        except Exception:
            return False, part_path
        cffi_curl_opts: dict[Any, Any] = {}
        if clean_local and not norm_cffi_proxy and not is_loopback_url(url):
            curl_opt_cls = getattr(curl_cffi, "CurlOpt", None)
            ipres_opt = getattr(curl_opt_cls, "IPRESOLVE", None) if curl_opt_cls is not None else None
            if ipres_opt is None:
                return False, part_path
            cffi_curl_opts[ipres_opt] = 2 if ":" in clean_local else 1
            if clean_local not in ("0.0.0.0", "::"):
                iface_opt = getattr(curl_opt_cls, "INTERFACE", None)
                if iface_opt is not None:
                    cffi_curl_opts[iface_opt] = clean_local
        try:
            with curl_requests.Session(impersonate="chrome") as sess:
                cffi_cookies: Any = None
                if isinstance(cookies, dict):
                    cffi_cookies = cookies
                elif cookies is not None:
                    jar = getattr(cookies, "jar", cookies)
                    now_ts = time.time()
                    p_url = urlparse(url)
                    u_https = p_url.scheme.lower() == "https"
                    set_fn = getattr(getattr(sess, "cookies", None), "set", None)
                    loaded_via_jar = False
                    if callable(set_fn):
                        try:
                            for ck in jar:
                                exp = getattr(ck, "expires", None)
                                if exp is not None and exp < now_ts:
                                    continue
                                is_sec = bool(getattr(ck, "secure", False))
                                if is_sec and not u_https:
                                    continue
                                dom_val = getattr(ck, "domain", "") or ""
                                path_val = getattr(ck, "path", "/") or "/"
                                try:
                                    set_fn(ck.name, ck.value or "", domain=dom_val, path=path_val, secure=is_sec)
                                except TypeError:
                                    # Some curl_cffi versions or minimal shims omit `secure=` kwarg:
                                    # already skipped secure cookies for non-HTTPS URLs above
                                    set_fn(ck.name, ck.value or "", domain=dom_val, path=path_val)
                            loaded_via_jar = True
                        except Exception:
                            loaded_via_jar = False
                            clear_fn = getattr(getattr(sess, "cookies", None), "clear", None)
                            if callable(clear_fn):
                                try:
                                    clear_fn()
                                except Exception:
                                    pass
                    if not loaded_via_jar:
                        try:
                            u_host = (p_url.hostname or "").lower()
                            u_path = p_url.path or "/"
                            matched: dict[str, str] = {}
                            for ck in jar:
                                exp = getattr(ck, "expires", None)
                                if exp is not None and exp < now_ts:
                                    continue
                                if getattr(ck, "secure", False) and not u_https:
                                    continue
                                cdom = (getattr(ck, "domain", "") or "").lower().lstrip(".")
                                if not cdom or (u_host != cdom and not u_host.endswith("." + cdom)):
                                    continue
                                cpath = getattr(ck, "path", "/") or "/"
                                if cpath != "/" and not (u_path == cpath or u_path.startswith(cpath.rstrip("/") + "/")):
                                    continue
                                matched[ck.name] = ck.value or ""
                            if matched:
                                cffi_cookies = matched
                        except Exception:
                            pass
                get_kwargs: dict[str, Any] = {"headers": req_headers, "stream": True, "timeout": 30}
                if cffi_cookies:
                    get_kwargs["cookies"] = cffi_cookies
                applied_setopt = False
                if cffi_curl_opts:
                    sess_curl = getattr(sess, "curl", None)
                    setopt_fn = getattr(sess_curl, "setopt", None)
                    if callable(setopt_fn):
                        for opt_k, opt_v in cffi_curl_opts.items():
                            setopt_fn(opt_k, opt_v)
                        applied_setopt = True
                    get_kwargs["curl_options"] = dict(cffi_curl_opts)
                if norm_cffi_proxy and not is_loopback_url(url):
                    get_kwargs["proxies"] = {"http": norm_cffi_proxy, "https": norm_cffi_proxy}
                elif is_loopback_url(url) or clean_local:
                    get_kwargs["proxies"] = {"http": None, "https": None}
                try:
                    resp = sess.get(url, **get_kwargs)
                except TypeError as cffi_te:
                    if not cffi_curl_opts or "curl_options" not in str(cffi_te) or not applied_setopt:
                        return False, part_path
                    get_kwargs.pop("curl_options", None)
                    resp = sess.get(url, **get_kwargs)
                stream_started = False
                try:
                    if resp.status_code >= 400:
                        return False, part_path
                    if expect_file:
                        ctype = (resp.headers.get("content-type") or "").lower()
                        cdisp = (resp.headers.get("content-disposition") or "").lower()
                        if "text/html" in ctype and "attachment" not in cdisp:
                            return False, part_path
                    stream_started = True
                    append_mode = False
                    if resp.status_code == 206 and existing > 0:
                        cr = resp.headers.get("content-range") or ""
                        m_cr = re.match(r"bytes\s+(\d+)-", cr, re.IGNORECASE)
                        if m_cr and int(m_cr.group(1)) == existing:
                            append_mode = True
                    written = existing if append_mode else 0
                    clen_raw = resp.headers.get("content-length") or ""
                    stream_len = int(clen_raw) if str(clen_raw).isdigit() else 0
                    # Unlink stale .aetherpart BEFORE updating validators/DB/Content-Disposition/disk check on 200 OK restart
                    had_stale_part = (not append_mode) and part_path.exists()
                    if had_stale_part:
                        try:
                            _safe_unlink(part_path)
                        except OSError:
                            pass
                    resp_etag = (resp.headers.get("etag") or "").strip()
                    resp_lm = (resp.headers.get("last-modified") or "").strip()
                    ar_ok = "bytes" in (resp.headers.get("accept-ranges") or "").lower() or resp.status_code == 206
                    with self._lock:
                        it = self._items.get(download_id)
                        if it:
                            if ar_ok and not it.supports_range:
                                it.supports_range = True
                            if not append_mode and (existing > 0 or had_stale_part):
                                it.downloaded_bytes = 0
                                it.total_bytes = stream_len
                                it.etag = resp_etag if (resp_etag and not resp_etag.startswith("W/")) else ""
                                it.last_modified = resp_lm
                                self.db.upsert_download(it)
                            else:
                                if resp_etag and not resp_etag.startswith("W/"):
                                    it.etag = resp_etag
                                if resp_lm:
                                    it.last_modified = resp_lm
                    raw_cd = resp.headers.get("content-disposition") or ""
                    if not append_mode and raw_cd and not cd_applied[0]:
                        cd_name = parse_content_disposition(raw_cd)
                        if cd_name:
                            cd_applied[0] = True
                            with self._lock:
                                it = self._items.get(download_id)
                                if it and it.filename != cd_name:
                                    reserved = self._reserved_filenames(part_path.parent, download_id)
                                    it.filename = _unique_target_path(part_path.parent, cd_name, reserved=reserved).name
                                    it.category = infer_category(it.filename)
                                    part_path = Path(f"{part_path.parent / it.filename}.aetherpart")
                                    self._active_part_paths[download_id] = part_path
                                    self.db.upsert_download(it)
                    expected_total = (written + stream_len) if (append_mode and stream_len > 0) else stream_len
                    if expected_total > 0:
                        _ensure_disk_space(part_path.parent, expected_total, already_allocated=written)
                    final_written = self._consume_single_stream_chunks(
                        download_id,
                        resp.iter_content(chunk_size=262144),
                        part_path,
                        append_mode,
                        written,
                        expected_total,
                        should_stop,
                        host_key,
                        quota_buf,
                    )
                    if expected_total > 0 and not should_stop() and final_written < expected_total:
                        raise RuntimeError(
                            f"Incomplete curl_cffi stream ({final_written} / {expected_total} bytes received)"
                        )
                    return True, part_path
                finally:
                    close_fn = getattr(resp, "close", None)
                    if callable(close_fn):
                        try:
                            close_fn()
                        except Exception:
                            pass
        except (_InsufficientDiskSpaceError, _DownloadCancelled, _DownloadPaused):
            raise
        except Exception as exc:
            if locals().get("stream_started"):
                if should_stop():
                    return True, part_path
                if isinstance(exc, RuntimeError):
                    raise
                raise RuntimeError(f"curl_cffi stream interrupted: {exc}") from exc
            return False, part_path

    def _run_single_stream_http(
        self,
        download_id: str,
        url: str,
        extra_headers: dict[str, str],
        part_path: Path,
        supports_range: bool,
        pause_ev: threading.Event,
        cancel_ev: threading.Event,
        should_stop: Callable[[], bool],
        *,
        host_key: str = "",
        cookies: Any = None,
        expect_file: bool = False,
        refresh_url_cb: Callable[[], tuple[str, dict[str, str]] | None] | None = None,
        prefer_cffi_first: bool = False,
        proxy_url: str | None = None,
        local_address: str | None = None,
    ) -> None:
        part_path.parent.mkdir(parents=True, exist_ok=True)
        attempt = 0
        burst_429_retries = 0
        url_refreshed = False
        cd_applied = [False]
        initial_existing = part_path.stat().st_size if (part_path.exists() and supports_range) else 0
        fallback_host = host_key or (urlparse(url).hostname or "").lower() or "http"
        _init_h, eff_cookies = merge_cookie_header_into_jar(
            self._http_headers(url, extra_headers), cookies, url
        )

        with make_http_client(
            proxy_url=proxy_url,
            local_address=local_address,
            target_url=url,
            follow_redirects=True,
            timeout=httpx.Timeout(30.0, connect=10.0),
            cookies=eff_cookies,
        ) as client:
            while True:
                if cancel_ev.is_set():
                    raise _DownloadCancelled()
                if pause_ev.is_set() or self._stop_manager.is_set():
                    raise _DownloadPaused()

                with self._lock:
                    part_path = self._active_part_paths.get(download_id) or part_path
                    it_meta = self._items.get(download_id)
                    known_total = it_meta.total_bytes if it_meta else 0
                    if_range_val = (it_meta.etag or it_meta.last_modified) if it_meta else ""
                    has_chunks_meta = bool(it_meta and it_meta.chunks)
                    if it_meta and it_meta.supports_range:
                        supports_range = True
                existing = part_path.stat().st_size if (part_path.exists() and supports_range and not has_chunks_meta) else 0
                if known_total > 0 and existing == known_total and not has_chunks_meta:
                    break
                if known_total > 0 and existing > known_total:
                    existing = 0

                req_headers = self._http_headers(url, extra_headers)
                if existing > 0:
                    req_headers["Range"] = f"bytes={existing}-"
                    if if_range_val:
                        req_headers["If-Range"] = if_range_val
                req_headers_no_ck, cur_cookies = merge_cookie_header_into_jar(req_headers, cookies, url)
                if cur_cookies is not None and cur_cookies is not eff_cookies:
                    try:
                        client.cookies.update(cur_cookies)
                    except Exception:
                        pass

                quota_buf = [0]

                try:
                    with client.stream("GET", url, headers=req_headers_no_ck) as resp:
                        apply_stream_tcp_nodelay(resp)
                        if resp.status_code == 416 and existing > 0:
                            cr416 = resp.headers.get("content-range") or ""
                            tot416 = int(cr416.rsplit("/", 1)[-1].strip()) if ("/" in cr416 and cr416.rsplit("/", 1)[-1].strip().isdigit()) else known_total
                            if tot416 > 0 and existing == tot416:
                                break
                            if tot416 > 0 and existing > tot416:
                                try:
                                    _safe_unlink(part_path)
                                except OSError:
                                    pass
                                with self._lock:
                                    it_r = self._items.get(download_id)
                                    if it_r:
                                        it_r.downloaded_bytes = 0
                                        it_r.total_bytes = tot416
                                        it_r.etag = ""
                                        it_r.last_modified = ""
                                        self.db.upsert_download(it_r)
                                continue
                        if resp.status_code == 509:
                            hdrs = dict(resp.headers)
                            wait_s, exact_hdr = parse_retry_after_header(hdrs)
                            raise _QuotaCooldownError(
                                wait_s,
                                fallback_host,
                                f"Host quota / rate limit reached (HTTP {resp.status_code})",
                                exact=exact_hdr,
                            )
                        if resp.status_code == 429:
                            hdrs = dict(resp.headers)
                            wait_s, exact_hdr = parse_retry_after_header(hdrs)
                            if exact_hdr and wait_s < 60 and burst_429_retries < 2:
                                burst_429_retries += 1
                                self._sleep_interruptible(float(wait_s), should_stop)
                                continue
                            if not exact_hdr and burst_429_retries < 1 and str(getattr(self.settings, "proxy_mode", "off")) == "off":
                                burst_429_retries += 1
                                self._sleep_interruptible(3.0, should_stop)
                                continue
                            cd_wait = wait_s if exact_hdr else 300
                            raise _QuotaCooldownError(
                                cd_wait,
                                fallback_host,
                                "Host rate limit reached (HTTP 429)",
                                exact=exact_hdr,
                            )
                        if resp.status_code == 403 and prefer_cffi_first:
                            cffi_ok, part_path = self._try_curl_cffi_stream(
                                download_id,
                                url,
                                req_headers,
                                part_path,
                                existing,
                                should_stop,
                                host_key,
                                expect_file,
                                quota_buf,
                                cd_applied,
                                cookies=cookies,
                                proxy_url=proxy_url,
                                local_address=local_address,
                            )
                            if cffi_ok:
                                break
                        # Refresh expired URLs & try curl_cffi TLS impersonation BEFORE ever wiping partial progress!
                        if resp.status_code in (403, 410) and not url_refreshed and refresh_url_cb is not None:
                            refreshed_pair = refresh_url_cb()
                            if refreshed_pair:
                                url, extra_headers = refreshed_pair
                                url_refreshed = True
                                continue
                        if resp.status_code == 403 and not prefer_cffi_first:
                            cffi_ok, part_path = self._try_curl_cffi_stream(
                                download_id,
                                url,
                                req_headers,
                                part_path,
                                existing,
                                should_stop,
                                host_key,
                                expect_file,
                                quota_buf,
                                cd_applied,
                                cookies=cookies,
                                proxy_url=proxy_url,
                                local_address=local_address,
                            )
                            if cffi_ok:
                                break
                        if existing > 0 and "Range" in req_headers and resp.status_code in (403, 416, 503) and not should_stop():
                            supports_range = False
                            try:
                                _safe_unlink(part_path)
                            except OSError:
                                pass
                            with self._lock:
                                it_r = self._items.get(download_id)
                                if it_r:
                                    it_r.supports_range = False
                                    it_r.downloaded_bytes = 0
                                    it_r.total_bytes = 0
                                    it_r.etag = ""
                                    it_r.last_modified = ""
                                    self.db.upsert_download(it_r)
                            continue
                        if resp.status_code == 407 and proxy_url:
                            raise httpx.ProxyError("HTTP 407 Proxy Authentication Required")
                        if resp.status_code in (400, 401, 403, 404, 410, 451):
                            raise _PermanentHttpError(f"HTTP {resp.status_code} while downloading")
                        if resp.status_code >= 400:
                            raise RuntimeError(f"HTTP {resp.status_code} while downloading")
                        raw_cdisp = resp.headers.get("content-disposition") or ""
                        if expect_file:
                            ctype = (resp.headers.get("content-type") or "").lower()
                            cdisp_low = raw_cdisp.lower()
                            if "text/html" in ctype and "attachment" not in cdisp_low:
                                raise _HtmlResponseError(
                                    "Host returned a webpage instead of the file (login, quota, or verification gate) — click 'Verify in App' to download."
                                )
                        append_mode = False
                        cr_mismatch_total = 0
                        if resp.status_code == 206 and existing > 0:
                            cr = resp.headers.get("content-range") or ""
                            m_cr = re.match(r"bytes\s+(\d+)-[^/]*(?:/(\d+|\*))?", cr, re.IGNORECASE)
                            if m_cr:
                                cr_tot = int(m_cr.group(2)) if (m_cr.group(2) and m_cr.group(2).isdigit()) else 0
                                if cr_tot > 0 and known_total > 0 and cr_tot != known_total:
                                    cr_mismatch_total = cr_tot
                                elif int(m_cr.group(1)) == existing:
                                    append_mode = True
                            if not append_mode:
                                try:
                                    _safe_unlink(part_path)
                                except OSError:
                                    pass
                                with self._lock:
                                    it_r = self._items.get(download_id)
                                    if it_r:
                                        it_r.downloaded_bytes = 0
                                        it_r.total_bytes = cr_mismatch_total
                                        it_r.etag = ""
                                        it_r.last_modified = ""
                                        self.db.upsert_download(it_r)
                                continue
                        written = existing if append_mode else 0
                        clen_raw = resp.headers.get("content-length") or ""
                        stream_len = int(clen_raw) if clen_raw.isdigit() else 0

                        # CRITICAL: When restarting from byte 0 (200 OK / If-Range mismatch), unlink stale .aetherpart
                        # BEFORE updating ETag/Last-Modified/total_bytes/DB, BEFORE Content-Disposition rename, and BEFORE _ensure_disk_space!
                        had_stale_part = (not append_mode) and part_path.exists()
                        if had_stale_part:
                            try:
                                _safe_unlink(part_path)
                            except OSError:
                                pass

                        resp_etag = (resp.headers.get("etag") or "").strip()
                        resp_lm = (resp.headers.get("last-modified") or "").strip()
                        if "bytes" in (resp.headers.get("accept-ranges") or "").lower() or resp.status_code == 206:
                            supports_range = True
                        with self._lock:
                            it_r = self._items.get(download_id)
                            if it_r:
                                if supports_range and not it_r.supports_range:
                                    it_r.supports_range = True
                                if not append_mode and (existing > 0 or had_stale_part):
                                    it_r.downloaded_bytes = 0
                                    it_r.total_bytes = stream_len
                                    it_r.etag = resp_etag if (resp_etag and not resp_etag.startswith("W/")) else ""
                                    it_r.last_modified = resp_lm
                                    self.db.upsert_download(it_r)
                                else:
                                    if resp_etag and not resp_etag.startswith("W/"):
                                        it_r.etag = resp_etag
                                    if resp_lm:
                                        it_r.last_modified = resp_lm

                        if not append_mode and raw_cdisp and not cd_applied[0]:
                            cd_name = parse_content_disposition(raw_cdisp)
                            if cd_name:
                                cd_applied[0] = True
                                with self._lock:
                                    it = self._items.get(download_id)
                                    if it and it.filename != cd_name:
                                        reserved = self._reserved_filenames(part_path.parent, download_id)
                                        it.filename = _unique_target_path(part_path.parent, cd_name, reserved=reserved).name
                                        it.category = infer_category(it.filename)
                                        part_path = Path(f"{part_path.parent / it.filename}.aetherpart")
                                        self._active_part_paths[download_id] = part_path
                                        self.db.upsert_download(it)

                        expected_total = (written + stream_len) if (append_mode and stream_len > 0) else stream_len
                        if expected_total > 0:
                            _ensure_disk_space(part_path.parent, expected_total, already_allocated=written)

                        final_written = self._consume_single_stream_chunks(
                            download_id,
                            self._iter_http_stream(resp, should_stop, initial_offset=written),
                            part_path,
                            append_mode,
                            written,
                            expected_total,
                            should_stop,
                            host_key,
                            quota_buf,
                        )
                        if expected_total > 0 and not should_stop() and final_written < expected_total:
                            raise RuntimeError(
                                f"Incomplete HTTP stream ({final_written} / {expected_total} bytes received)"
                            )
                    break
                except (
                    _QuotaCooldownError,
                    _PermanentHttpError,
                    _InsufficientDiskSpaceError,
                    _DownloadCancelled,
                    _DownloadPaused,
                    httpx.ProxyError,
                ):
                    raise
                except (httpx.ConnectError, httpx.ConnectTimeout) as c_exc:
                    if (proxy_url or local_address) and existing <= initial_existing:
                        raise c_exc
                    attempt += 1
                    if should_stop() or attempt > MAX_CHUNK_RETRIES:
                        raise c_exc
                    self._sleep_interruptible(float(attempt), should_stop)
                except _HtmlResponseError:
                    try:
                        if part_path.exists() and part_path.stat().st_size == 0:
                            _safe_unlink(part_path)
                    except OSError:
                        pass
                    raise
                except Exception as exc:
                    attempt += 1
                    if should_stop() or attempt > MAX_CHUNK_RETRIES:
                        raise exc
                    self._sleep_interruptible(float(attempt), should_stop)
                finally:
                    if host_key and quota_buf[0] > 0:
                        self.quotas.record_transfer(host_key, quota_buf[0])
                        quota_buf[0] = 0

        with self._lock:
            it = self._items.get(download_id)
            if it:
                it.downloaded_bytes = part_path.stat().st_size if part_path.exists() else 0
                self.db.upsert_download(it)

    def _download_ytdlp(
        self,
        download_id: str,
        pause_ev: threading.Event,
        cancel_ev: threading.Event,
        *,
        proxy_url: str | None = None,
        local_address: str | None = None,
    ) -> Path:
        if yt_dlp is None:
            raise RuntimeError("yt-dlp is not installed")

        with self._lock:
            item = self._items.get(download_id)
            if item is None or cancel_ev.is_set():
                raise _DownloadCancelled()
            url = item.url
            save_dir = _safe_host_path(item.save_dir)
            if not (os.name == "nt" and "nt" not in sys.builtin_module_names and re.match(r"^(?:\\\\\?\\)?[A-Za-z]:[\\/]|^\\\\", str(item.save_dir))):
                save_dir.mkdir(parents=True, exist_ok=True)
            fmt_choice = item.format_id
            ydl_format_spec = item.ydl_format_spec
            container = item.container
            is_live = item.is_live
            live_from_start = item.live_from_start
            raw_clean = sanitize_filename(item.filename, "media", unquote_name=False)
            raw_low = raw_clean.lower()
            base_stem = raw_clean
            for known_ext in _KNOWN_MEDIA_EXTS:
                if raw_low.endswith(known_ext):
                    base_stem = raw_clean[: -len(known_ext)]
                    break
            reserved = self._reserved_filenames(save_dir, download_id)
            ext_hint = ".mp3" if fmt_choice == "audio_mp3" else ".flac" if fmt_choice == "audio_flac" else (
                f".{container}" if container in ("mp4", "webm", "mkv") else ".mp4"
            )
            # Check if we are resuming existing yt-dlp .part files owned by this download's current stem
            existing_part_bytes = 0
            try:
                for p in save_dir.iterdir():
                    if p.is_file() and p.name.startswith(f"{base_stem}.") and p.name.endswith(".part"):
                        existing_part_bytes += p.stat().st_size
            except OSError:
                existing_part_bytes = 0
            can_reuse_stem = existing_part_bytes > 0 and f"{base_stem}{ext_hint}".lower() not in reserved
            if can_reuse_stem:
                unique_hint = save_dir / f"{base_stem}{ext_hint}"
                stem = base_stem
            else:
                unique_hint = _unique_target_path(save_dir, f"{base_stem}{ext_hint}", reserved=reserved)
                stem = unique_hint.name[: -len(ext_hint)]
                item.filename = unique_hint.name
                self.db.upsert_download(item)
            fallback_filename = item.filename
            self._ytdlp_stems[download_id] = (save_dir, stem)
            cookies_browser = self.settings.cookies_browser
            cookies_file = self.settings.cookies_file
            known_total = item.total_bytes

        if known_total > 0:
            _ensure_disk_space(save_dir, known_total, already_allocated=existing_part_bytes)

        format_map = {
            "best": "bestvideo+bestaudio/best",
            "2160p": "bestvideo[height<=2160]+bestaudio/best[height<=2160]/best",
            "1440p": "bestvideo[height<=1440]+bestaudio/best[height<=1440]/best",
            "1080p": "bestvideo[height<=1080]+bestaudio/best[height<=1080]/best",
            "720p": "bestvideo[height<=720]+bestaudio/best[height<=720]/best",
            "480p": "bestvideo[height<=480]+bestaudio/best[height<=480]/best",
            "360p": "bestvideo[height<=360]+bestaudio/best[height<=360]/best",
            "240p": "bestvideo[height<=240]+bestaudio/best[height<=240]/best",
            "144p": "bestvideo[height<=144]+bestaudio/best[height<=144]/best",
            "audio_mp3": "bestaudio/best",
            "audio_flac": "bestaudio/best",
        }
        ffmpeg_ok = has_ffmpeg()
        if not ffmpeg_ok:
            if fmt_choice in ("audio_mp3", "audio_flac"):
                raise RuntimeError("ffmpeg is required for audio conversion. Install ffmpeg and retry.")
            caps = {"2160p": 2160, "1440p": 1440, "1080p": 1080, "720p": 720, "480p": 480, "360p": 360, "240p": 240, "144p": 144}
            cap = caps.get(fmt_choice)
            ydl_format = f"best[height<={cap}]/best" if cap else "best"
        elif ydl_format_spec:
            ydl_format = ydl_format_spec
        else:
            ydl_format = format_map.get(fmt_choice, "bestvideo+bestaudio/best")

        postprocessors: list[dict[str, Any]] = []
        if fmt_choice == "audio_mp3":
            postprocessors.append(
                {
                    "key": "FFmpegExtractAudio",
                    "preferredcodec": "mp3",
                    "preferredquality": "320",
                }
            )
        elif fmt_choice == "audio_flac":
            postprocessors.append(
                {
                    "key": "FFmpegExtractAudio",
                    "preferredcodec": "flac",
                }
            )

        norm_save_dir = _norm_cli_path(save_dir)
        safe_dir_tmpl = norm_save_dir.replace("%", "%%")
        safe_stem_tmpl = stem.replace("%", "%%")
        is_win_tmpl = bool(re.match(r"^[A-Za-z]:[\\/]", norm_save_dir) or norm_save_dir.startswith("\\\\"))
        join_fn = ntpath.join if is_win_tmpl else os.path.join
        outtmpl = join_fn(safe_dir_tmpl, f"{safe_stem_tmpl}.%(ext)s")
        final_filepath: list[str] = []
        last_persist = [time.monotonic()]
        stream_done_by_file: dict[str, int] = {}
        stream_total_by_file: dict[str, int] = {}
        ydl_state_lock = threading.Lock()

        def ydl_stop() -> bool:
            return cancel_ev.is_set() or pause_ev.is_set() or self._stop_manager.is_set()

        def progress_hook(d: dict[str, Any]) -> None:
            if cancel_ev.is_set():
                raise _DownloadCancelled()
            if pause_ev.is_set() or self._stop_manager.is_set():
                raise _DownloadPaused()

            status = d.get("status")
            fn_key = str(d.get("filename") or d.get("tmpfilename") or "main")
            if status == "downloading":
                downloaded = int(d.get("downloaded_bytes") or 0)
                total = int(d.get("total_bytes") or d.get("total_bytes_estimate") or 0)
                speed = float(d.get("speed") or 0.0)
                eta = int(d.get("eta") or 0)
                with ydl_state_lock:
                    prev_done = stream_done_by_file.get(fn_key, 0)
                    delta = max(0, downloaded - prev_done)
                    stream_done_by_file[fn_key] = downloaded
                    if total > 0:
                        stream_total_by_file[fn_key] = total
                    agg_done = sum(stream_done_by_file.values())
                    agg_total = sum(stream_total_by_file.values())
                if delta > 0:
                    self._limiter.consume(delta, ydl_stop)
                    if cancel_ev.is_set():
                        raise _DownloadCancelled()
                    if pause_ev.is_set() or self._stop_manager.is_set():
                        raise _DownloadPaused()
                persist_yd: tuple[int, int, float, int] | None = None
                with self._lock:
                    now = time.monotonic()
                    self._last_progress_ts[download_id] = now
                    it = self._items.get(download_id)
                    if it:
                        it.downloaded_bytes = agg_done
                        if agg_total > 0:
                            it.total_bytes = max(agg_total, agg_done)
                        it.speed_bps = speed
                        it.eta_seconds = eta
                        if now - last_persist[0] >= 1.5:
                            last_persist[0] = now
                            persist_yd = (it.total_bytes, it.downloaded_bytes, it.speed_bps, it.eta_seconds)
                if persist_yd is not None:
                    self.db.update_download_progress(
                        download_id,
                        total_bytes=persist_yd[0],
                        downloaded_bytes=persist_yd[1],
                        speed_bps=persist_yd[2],
                        eta_seconds=persist_yd[3],
                    )
                self._emit_update()
            elif status == "finished":
                fn = d.get("filename")
                with ydl_state_lock:
                    if fn:
                        final_filepath.append(str(fn))
                    fin_bytes = int(d.get("total_bytes") or d.get("downloaded_bytes") or stream_done_by_file.get(fn_key, 0))
                    if fin_bytes > 0:
                        stream_done_by_file[fn_key] = fin_bytes
                        stream_total_by_file[fn_key] = fin_bytes

        def postprocessor_hook(d: dict[str, Any]) -> None:
            if cancel_ev.is_set():
                raise _DownloadCancelled()
            if pause_ev.is_set() or self._stop_manager.is_set():
                raise _DownloadPaused()
            if d.get("status") == "started":
                with self._lock:
                    it = self._items.get(download_id)
                    if it:
                        it.speed_bps = 0.0
                        it.eta_seconds = 0
                self._emit_update()
            info = d.get("info_dict") or {}
            fp = info.get("filepath")
            if fp:
                with ydl_state_lock:
                    final_filepath.append(str(fp))

        logger = _SilentYdlLogger()
        ydl_opts: dict[str, Any] = {
            "quiet": True,
            "no_warnings": True,
            "noprogress": True,
            "logger": logger,
            "format": ydl_format,
            "outtmpl": outtmpl,
            "postprocessors": postprocessors,
            "progress_hooks": [progress_hook],
            "postprocessor_hooks": [postprocessor_hook],
            "retries": 10,
            "fragment_retries": 10,
            "buffersize": 262144,
            "resize_buffer": False,
            "continuedl": True,
            "socket_timeout": 30,
            "js_runtimes": detect_js_runtimes(),
            "remote_components": ["ejs:github"],
        }
        if not fmt_choice.startswith("audio_") and not is_live and ffmpeg_ok:
            ydl_opts["merge_output_format"] = (
                container if container in ("mp4", "webm", "mkv") else "mp4"
            )
        if ffmpeg_ok:
            ffmpeg_bin = find_binary("ffmpeg")
            if ffmpeg_bin:
                ydl_opts["ffmpeg_location"] = ffmpeg_bin
        frag_conns = max(1, min(int(self.settings.chunks_per_download), 8))
        if is_live:
            ydl_opts["hls_use_mpegts"] = True
            ydl_opts["hls_prefer_native"] = True
            if live_from_start:
                ydl_opts["live_from_start"] = True
                if frag_conns > 1:
                    ydl_opts["concurrent_fragment_downloads"] = frag_conns
        else:
            # 10 MiB HTTP chunks bypass GoogleVideo/YouTube single-stream throttling
            ydl_opts["http_chunk_size"] = 10 * 1024 * 1024
            if frag_conns > 1:
                ydl_opts["concurrent_fragment_downloads"] = frag_conns

        cookie_opts = ydl_cookie_opts(cookies_browser, cookies_file)
        if cookie_opts:
            ydl_opts.update(cookie_opts)
        norm_ydl_proxy = normalize_proxy_url(proxy_url)
        clean_ydl_local = str(local_address or "").strip()
        if norm_ydl_proxy and not is_loopback_url(url):
            ydl_opts["proxy"] = norm_ydl_proxy
        elif clean_ydl_local and not is_loopback_url(url):
            ydl_opts["source_address"] = clean_ydl_local

        def run_ydl(opts: dict[str, Any]) -> None:
            with ydl_state_lock:
                stream_done_by_file.clear()
                stream_total_by_file.clear()
                final_filepath.clear()
            with yt_dlp.YoutubeDL(opts) as ydl:
                info = ydl.extract_info(url, download=True)
                with ydl_state_lock:
                    if info and not final_filepath:
                        prepared = ydl.prepare_filename(info)
                        final_filepath.append(prepared)

        try:
            run_ydl(ydl_opts)
        except (_DownloadCancelled, _DownloadPaused):
            raise
        except Exception as first_exc:
            # If live_from_start was unsupported by the broadcast, retry from current live edge
            if (
                is_live
                and ydl_opts.get("live_from_start")
                and not cancel_ev.is_set()
                and not pause_ev.is_set()
                and not self._stop_manager.is_set()
            ):
                retry_live = {
                    k: v for k, v in ydl_opts.items()
                    if k not in ("live_from_start", "concurrent_fragment_downloads")
                }
                try:
                    run_ydl(retry_live)
                    first_exc = None  # type: ignore[assignment]
                except (_DownloadCancelled, _DownloadPaused):
                    raise
                except Exception as exc2:
                    first_exc = exc2
            if first_exc is not None:
                # If cookies triggered a session/challenge failure on a public stream, retry once without cookies
                if (
                    cookie_opts
                    and not cancel_ev.is_set()
                    and not pause_ev.is_set()
                    and not self._stop_manager.is_set()
                ):
                    no_ck_opts = {k: v for k, v in ydl_opts.items() if k != "cookiefile"}
                    no_ck_opts.pop("live_from_start", None)
                    try:
                        run_ydl(no_ck_opts)
                        first_exc = None  # type: ignore[assignment]
                    except (_DownloadCancelled, _DownloadPaused):
                        raise
                    except Exception:
                        pass
            if first_exc is not None:
                raise RuntimeError(logger.last_error or str(first_exc)) from first_exc

        with ydl_state_lock:
            last_fp = final_filepath[-1] if final_filepath else ""
        if last_fp:
            if "nt" not in sys.builtin_module_names and last_fp.startswith("\\") and not last_fp.startswith("\\\\"):
                last_fp = last_fp.replace("\\", "/")
            from pathlib import PosixPath

            candidate = PosixPath(last_fp) if "nt" not in sys.builtin_module_names else Path(last_fp)
            if fmt_choice == "audio_mp3":
                mp3_cand = candidate.with_suffix(".mp3")
                if mp3_cand.exists():
                    return mp3_cand
            elif fmt_choice == "audio_flac":
                flac_cand = candidate.with_suffix(".flac")
                if flac_cand.exists():
                    return flac_cand
            if candidate.exists():
                return candidate
            for alt_ext in (".ts", ".mp4", ".webm", ".mkv", ".m4a", ".opus", ".ogg", ".wav"):
                alt = candidate.with_suffix(alt_ext)
                if alt.exists():
                    return alt
        return save_dir / fallback_filename
