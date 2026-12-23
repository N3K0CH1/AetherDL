# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Native Windows 10/11 frameless Edge WebView2 window, Win32 clipboard monitor, DWM styling & single-instance IPC."""

from __future__ import annotations

import base64
import ctypes
import hashlib
import http.client
import http.server
import inspect
import json
import mimetypes
import os
import queue
import re
import secrets
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable
from urllib.parse import unquote, urlsplit

try:
    import webview  # type: ignore[import-not-found]
except Exception:  # pragma: no cover - safely importable on Linux / headless CI without pywebview
    webview = None  # type: ignore[assignment]

from . import APP_ID, APP_NAME
from .bridge import Bridge
from .capture.js_loader import WEBKIT_SHIM_JS
from .database import Database
from .downloader import DownloadManager
from .fs_io import _bind_win32, _win_long_fs_path
from .link_analyzer import extract_urls
from .net_utils import callable_accepts_kwarg
from .platform_utils import CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, _win_system_exe, data_home
from .web_capture import CaptureSessionManager
from .window_common import (
    CLI_URL_PREFIXES as _CLI_URL_PREFIXES,
    MAX_TEXT_IMPORT_BYTES,
    MAX_TORRENT_IMPORT_BYTES,
    UNSUPPORTED_IMPORT_BINARY_EXTS as _NON_LINK_BINARY_EXTS,
    decode_imported_link_bytes,
    notify_torrent_staged_on_window,
    open_window_capture_session,
    shutdown_window_subsystems,
)

# Win32 constants for frameless window dragging, 8-edge resizing, DWM styling & Unicode clipboard
WM_NCLBUTTONDOWN = 0x00A1
HTCAPTION = 2
HTLEFT = 10
HTRIGHT = 11
HTTOP = 12
HTTOPLEFT = 13
HTTOPRIGHT = 14
HTBOTTOM = 15
HTBOTTOMLEFT = 16
HTBOTTOMRIGHT = 17

SW_RESTORE = 9
CF_UNICODETEXT = 13
GMEM_MOVEABLE = 0x0002

DWMWA_USE_IMMERSIVE_DARK_MODE = 20
DWMWA_WINDOW_CORNER_PREFERENCE = 33
DWMWCP_DONOTROUND = 1
DWMWCP_ROUND = 2

AETHER_WIN32_MUTEX_NAME = "dev.n3k0ch1.AetherDL.Mutex"
_ORIG_WSTRING_AT = ctypes.wstring_at
_ORIG_PATH_READ_BYTES = Path.read_bytes


def _read_bounded_file(fs_p: Path | str, max_bytes: int) -> bytes:
    """Read at most `max_bytes + 1` bytes to prevent TOCTOU OOM while honoring mocked `Path.read_bytes`."""
    if isinstance(fs_p, Path) and Path.read_bytes is not _ORIG_PATH_READ_BYTES:
        return fs_p.read_bytes()[: max_bytes + 1]
    with (fs_p.open("rb") if isinstance(fs_p, Path) else open(fs_p, "rb")) as fh:
        return fh.read(max_bytes + 1)


def _ptr_val(val: Any) -> int:
    """Normalize a 64-bit HWND/HANDLE/HGLOBAL/LPVOID (`int | c_void_p | None`) to unsigned 64-bit int (0 if null)."""
    if val is None:
        return 0
    if isinstance(val, ctypes.c_void_p):
        return int(val.value or 0) & 0xFFFFFFFFFFFFFFFF
    if hasattr(val, "value") and not isinstance(val, (int, float, str, bytes)):
        raw = getattr(val, "value", 0)
        return (int(raw) & 0xFFFFFFFFFFFFFFFF) if raw else 0
    return int(val) & 0xFFFFFFFFFFFFFFFF

_RESIZE_EDGE_HT: dict[str, int] = {
    "n": HTTOP,
    "top": HTTOP,
    "s": HTBOTTOM,
    "bottom": HTBOTTOM,
    "w": HTLEFT,
    "left": HTLEFT,
    "e": HTRIGHT,
    "right": HTRIGHT,
    "nw": HTTOPLEFT,
    "top-left": HTTOPLEFT,
    "ne": HTTOPRIGHT,
    "top-right": HTTOPRIGHT,
    "sw": HTBOTTOMLEFT,
    "bottom-left": HTBOTTOMLEFT,
    "se": HTBOTTOMRIGHT,
    "bottom-right": HTBOTTOMRIGHT,
}

# Constant PowerShell WinRT Toast script reading title/body strictly from env vars (zero injection surface)
_PS_TOAST_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$appId = $env:AETHER_APP_ID
$t = [System.Security.SecurityElement]::Escape([string]$env:AETHER_NOTIF_TITLE)
$b = [System.Security.SecurityElement]::Escape([string]$env:AETHER_NOTIF_BODY)
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml("<toast><visual><binding template='ToastGeneric'><text>$t</text><text>$b</text></binding></visual></toast>")
$toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId).Show($toast)
""".strip()


def resolve_bundle_root() -> Path:
    """Return PyInstaller `_MEIPASS` extraction root when frozen, else repository/package root."""
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        mp = Path(meipass)
        if mp.is_dir():
            return mp
    return Path(__file__).resolve().parent.parent


def resolve_ui_index_path() -> Path:
    """Resolve `ui/index.html` across both source installs and PyInstaller `_MEIPASS` bundles."""
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        mp = Path(meipass)
        for rel in (Path("aether_dl") / "ui" / "index.html", Path("ui") / "index.html"):
            cand = mp / rel
            if cand.is_file():
                return cand
    return Path(__file__).resolve().parent / "ui" / "index.html"


def resolve_app_icon_path() -> Path | None:
    """Resolve `assets/icons/aether.ico` across source installs and PyInstaller `_MEIPASS` bundles."""
    meipass = getattr(sys, "_MEIPASS", None)
    candidates: list[Path] = []
    if meipass:
        candidates.append(Path(meipass) / "assets" / "icons" / "aether.ico")
    candidates.append(Path(__file__).resolve().parent.parent / "assets" / "icons" / "aether.ico")
    for p in candidates:
        if p.is_file():
            return p
    return None


def instance_file_path() -> Path:
    """Return `%LOCALAPPDATA%\\aether-dl\\instance.json` for single-instance CLI forwarding."""
    return data_home() / "aether-dl" / "instance.json"


def set_windows_app_user_model_id(app_id: str = APP_ID) -> bool:
    """Assign explicit Win32 AppUserModelID for taskbar icon grouping & WinRT Toast notifications."""
    windll = getattr(ctypes, "windll", None)
    if windll is None or not hasattr(windll, "shell32"):
        return False
    try:
        fn = _bind_win32(
            windll.shell32.SetCurrentProcessExplicitAppUserModelID,
            [ctypes.c_wchar_p],
            ctypes.c_int32,
        )
        return int(fn(app_id)) == 0
    except Exception:  # noqa: BLE001
        return False


def _ensure_win_aumid_registered(app_id: str = APP_ID, display_name: str = APP_NAME) -> bool:
    """Register per-user `HKCU\\Software\\Classes\\AppUserModelId\\<app_id>` so portable ZIP & source runs show Win10/11 toasts."""
    if sys.platform != "win32" and os.name != "nt":
        return False
    try:
        import winreg  # type: ignore[import-not-found]
    except ImportError:
        return False
    subkey = rf"Software\Classes\AppUserModelId\{app_id}"
    try:
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, "DisplayName", 0, winreg.REG_SZ, str(display_name or APP_NAME))
            icon_path = resolve_app_icon_path()
            if icon_path is not None:
                winreg.SetValueEx(key, "IconUri", 0, winreg.REG_SZ, str(icon_path))
            winreg.SetValueEx(key, "ShowInSettings", 0, winreg.REG_DWORD, 1)
        return True
    except Exception:  # noqa: BLE001
        return False


def acquire_windows_app_mutex_ex(name: str = AETHER_WIN32_MUTEX_NAME) -> tuple[int, bool]:
    """Create/open named Win32 mutex and return `(handle, already_exists)` atomically."""
    win_dll_cls = getattr(ctypes, "WinDLL", None)
    windll = getattr(ctypes, "windll", None)
    lib_loader_cls = getattr(ctypes, "LibraryLoader", None)
    windll_is_real = lib_loader_cls is not None and isinstance(windll, lib_loader_cls)
    k32 = None
    use_ct_err = False
    if windll_is_real and callable(win_dll_cls) and (os.name == "nt" or sys.platform == "win32"):
        try:
            k32 = win_dll_cls("kernel32", use_last_error=True)
            use_ct_err = True
        except Exception:  # noqa: BLE001
            k32 = None
    if k32 is None and windll is not None and hasattr(windll, "kernel32"):
        k32 = windll.kernel32
    if k32 is None:
        return 0, False
    create_fn = getattr(k32, "CreateMutexW", None)
    if not callable(create_fn):
        return 0, False
    try:
        _bind_win32(create_fn, [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p], ctypes.c_void_p)
        if use_ct_err:
            ctypes.set_last_error(0)
        handle = _ptr_val(create_fn(ctypes.c_void_p(0), 0, name))
        err = 0
        if handle:
            if use_ct_err:
                err = int(ctypes.get_last_error() or 0)
            else:
                gle = getattr(k32, "GetLastError", None)
                if callable(gle):
                    err = int(gle() or 0)
        return handle, bool(handle and err == 183)  # ERROR_ALREADY_EXISTS
    except Exception:  # noqa: BLE001
        return 0, False


def acquire_windows_app_mutex(name: str = AETHER_WIN32_MUTEX_NAME) -> int:
    """Create/open named Win32 mutex so Inno Setup `AppMutex` detects running instances during upgrade/uninstall."""
    handle, _exists = acquire_windows_app_mutex_ex(name)
    return handle


def release_windows_app_mutex(handle: int) -> bool:
    """Close a previously acquired Win32 mutex handle cleanly via 64-bit-safe `CloseHandle`."""
    h_addr = _ptr_val(handle)
    if not h_addr:
        return False
    windll = getattr(ctypes, "windll", None)
    if windll is None or not hasattr(windll, "kernel32"):
        return False
    close_fn = getattr(windll.kernel32, "CloseHandle", None)
    if not callable(close_fn):
        return False
    try:
        _bind_win32(close_fn, [ctypes.c_void_p], ctypes.c_int)
        return bool(close_fn(ctypes.c_void_p(h_addr)))
    except Exception:  # noqa: BLE001
        return False


def win32_is_window_maximized(hwnd: int) -> bool | None:
    """Query `user32.IsZoomed(hwnd)` safely on 64-bit Windows (`None` when `IsZoomed` is unavailable)."""
    hwnd_addr = _ptr_val(hwnd)
    if not hwnd_addr:
        return None
    windll = getattr(ctypes, "windll", None)
    if windll is None or not hasattr(windll, "user32"):
        return None
    fn = getattr(windll.user32, "IsZoomed", None)
    if not callable(fn):
        return None
    try:
        _bind_win32(fn, [ctypes.c_void_p], ctypes.c_int)
        return bool(fn(ctypes.c_void_p(hwnd_addr)))
    except Exception:  # noqa: BLE001
        return None


def apply_win11_dwm_attributes(hwnd: int, *, dark_mode: bool = True, rounded: bool = True) -> bool:
    """Apply Windows 11 DWM rounded corners (`DWMWCP_ROUND`) and immersive dark frame (`20`)."""
    hwnd_addr = _ptr_val(hwnd)
    if not hwnd_addr:
        return False
    windll = getattr(ctypes, "windll", None)
    if windll is None or not hasattr(windll, "dwmapi"):
        return False
    applied = False
    try:
        dwm_set = _bind_win32(
            windll.dwmapi.DwmSetWindowAttribute,
            [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32],
            ctypes.c_int32,
        )

        dark_val = ctypes.c_int32(1 if dark_mode else 0)
        hr_dark = dwm_set(
            ctypes.c_void_p(hwnd_addr),
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            ctypes.byref(dark_val),
            ctypes.sizeof(dark_val),
        )
        if int(hr_dark) == 0:
            applied = True

        corner_val = ctypes.c_int32(DWMWCP_ROUND if rounded else DWMWCP_DONOTROUND)
        hr_corner = dwm_set(
            ctypes.c_void_p(hwnd_addr),
            DWMWA_WINDOW_CORNER_PREFERENCE,
            ctypes.byref(corner_val),
            ctypes.sizeof(corner_val),
        )
        if int(hr_corner) == 0:
            applied = True
    except Exception:  # noqa: BLE001
        return False
    return applied


_DEFAULT_CLIPBOARD_MAX_BYTES = 1_048_576


def _decode_utf16le_from_ptr(
    ptr_addr: int,
    *,
    max_bytes: int = 0,
    cap_bytes: int = _DEFAULT_CLIPBOARD_MAX_BYTES,
) -> str:
    """Decode null-terminated UTF-16LE (`CF_UNICODETEXT`) from a 64-bit memory address safely."""
    if ctypes.wstring_at is not _ORIG_WSTRING_AT:
        return ctypes.wstring_at(ptr_addr)
    eff_cap = max(2, int(cap_bytes) if int(cap_bytes or 0) > 0 else _DEFAULT_CLIPBOARD_MAX_BYTES)
    if max_bytes > 0:
        nbytes = min(int(max_bytes), eff_cap) & ~1
        if nbytes <= 0:
            return ""
        return ctypes.string_at(ptr_addr, nbytes).decode("utf-16-le", errors="replace").split("\x00", 1)[0]
    if sys.platform == "win32":
        return _ORIG_WSTRING_AT(ptr_addr)
    u16_ptr = ctypes.cast(ctypes.c_void_p(ptr_addr), ctypes.POINTER(ctypes.c_uint16))
    max_units = max(1, eff_cap // 2)
    n = 0
    while n < max_units and u16_ptr[n] != 0:
        n += 1
    return ctypes.string_at(ptr_addr, n * 2).decode("utf-16-le", errors="replace")


class _ClipboardBusyError(RuntimeError):
    """Internal signal that Win32 OpenClipboard failed due to transient lock contention."""


def win32_read_clipboard_unicode(
    *,
    max_bytes: int = _DEFAULT_CLIPBOARD_MAX_BYTES,
    raise_on_busy: bool = False,
) -> str | None:
    """Read `CF_UNICODETEXT` directly via 64-bit-safe Win32 `user32`/`kernel32` APIs."""
    windll = getattr(ctypes, "windll", None)
    if windll is None or not hasattr(windll, "user32") or not hasattr(windll, "kernel32"):
        return None
    u32 = windll.user32
    k32 = windll.kernel32
    try:
        fmt_avail = _bind_win32(u32.IsClipboardFormatAvailable, [ctypes.c_uint32], ctypes.c_int)
        if not fmt_avail(CF_UNICODETEXT):
            return None
    except Exception:  # noqa: BLE001
        return None

    open_cb = _bind_win32(u32.OpenClipboard, [ctypes.c_void_p], ctypes.c_int)
    close_cb = _bind_win32(u32.CloseClipboard, [], ctypes.c_int)
    opened = False
    for _ in range(5):
        try:
            if open_cb(ctypes.c_void_p(0)):
                opened = True
                break
        except Exception:  # noqa: BLE001
            return None
        time.sleep(0.01)
    if not opened:
        if raise_on_busy:
            raise _ClipboardBusyError("Win32 clipboard temporarily locked by another process")
        return None

    try:
        get_data = _bind_win32(u32.GetClipboardData, [ctypes.c_uint32], ctypes.c_void_p)
        glock = _bind_win32(k32.GlobalLock, [ctypes.c_void_p], ctypes.c_void_p)
        gunlock = _bind_win32(k32.GlobalUnlock, [ctypes.c_void_p], ctypes.c_int)
        gsize_fn = getattr(k32, "GlobalSize", None)
        if callable(gsize_fn):
            _bind_win32(gsize_fn, [ctypes.c_void_p], ctypes.c_size_t)

        handle_addr = _ptr_val(get_data(CF_UNICODETEXT))
        if not handle_addr:
            return None
        global_size = 0
        if callable(gsize_fn):
            try:
                global_size = int(gsize_fn(ctypes.c_void_p(handle_addr)) or 0)
            except Exception:  # noqa: BLE001
                global_size = 0
        ptr_addr = _ptr_val(glock(ctypes.c_void_p(handle_addr)))
        if not ptr_addr:
            return None
        try:
            return _decode_utf16le_from_ptr(ptr_addr, max_bytes=global_size, cap_bytes=max_bytes)
        finally:
            gunlock(ctypes.c_void_p(handle_addr))
    except Exception:  # noqa: BLE001
        return None
    finally:
        try:
            close_cb()
        except Exception:  # noqa: BLE001
            pass


def win32_write_clipboard_unicode(text: str) -> bool:
    """Write `CF_UNICODETEXT` directly via 64-bit-safe Win32 `user32`/`kernel32` APIs."""
    windll = getattr(ctypes, "windll", None)
    if windll is None or not hasattr(windll, "user32") or not hasattr(windll, "kernel32"):
        return False
    u32 = windll.user32
    k32 = windll.kernel32

    open_cb = _bind_win32(u32.OpenClipboard, [ctypes.c_void_p], ctypes.c_int)
    close_cb = _bind_win32(u32.CloseClipboard, [], ctypes.c_int)
    opened = False
    for _ in range(5):
        try:
            if open_cb(ctypes.c_void_p(0)):
                opened = True
                break
        except Exception:  # noqa: BLE001
            return False
        time.sleep(0.01)
    if not opened:
        return False

    try:
        galloc = _bind_win32(k32.GlobalAlloc, [ctypes.c_uint32, ctypes.c_size_t], ctypes.c_void_p)
        glock = _bind_win32(k32.GlobalLock, [ctypes.c_void_p], ctypes.c_void_p)
        gunlock = _bind_win32(k32.GlobalUnlock, [ctypes.c_void_p], ctypes.c_int)
        gfree = _bind_win32(k32.GlobalFree, [ctypes.c_void_p], ctypes.c_void_p)
        empty_cb = _bind_win32(u32.EmptyClipboard, [], ctypes.c_int)
        set_data = _bind_win32(u32.SetClipboardData, [ctypes.c_uint32, ctypes.c_void_p], ctypes.c_void_p)

        encoded = (text or "").encode("utf-16-le") + b"\x00\x00"
        h_mem = _ptr_val(galloc(GMEM_MOVEABLE, len(encoded)))
        if not h_mem:
            return False
        ptr_addr = _ptr_val(glock(ctypes.c_void_p(h_mem)))
        if not ptr_addr:
            gfree(ctypes.c_void_p(h_mem))
            return False
        try:
            ctypes.memmove(ctypes.c_void_p(ptr_addr), encoded, len(encoded))
        finally:
            gunlock(ctypes.c_void_p(h_mem))
        if not empty_cb():
            gfree(ctypes.c_void_p(h_mem))
            return False
        if not _ptr_val(set_data(CF_UNICODETEXT, ctypes.c_void_p(h_mem))):
            gfree(ctypes.c_void_p(h_mem))
            return False
        return True
    except Exception:  # noqa: BLE001
        return False
    finally:
        try:
            close_cb()
        except Exception:  # noqa: BLE001
            pass


def _win32_clipboard_seq() -> int | None:
    windll = getattr(ctypes, "windll", None)
    if windll is None or not hasattr(windll, "user32"):
        return None
    fn = getattr(windll.user32, "GetClipboardSequenceNumber", None)
    if fn is None:
        return None
    try:
        _bind_win32(fn, [], ctypes.c_uint32)
        return int(fn())
    except Exception:  # noqa: BLE001
        return None


_PYWEBVIEW_FILE_TYPE_RE = re.compile(r"^([\w ]+)\((\*(?:\.(?:\w+|\*))*(?:;\*\.(?:\w+|\*))*)\)$")
_PYWEBVIEW_SINGLE_GLOB_RE = re.compile(r"^\*\.(?:\w+|\*)$")


def _normalize_pywebview_file_types(file_types: list[str] | tuple[str, ...] | None) -> tuple[str, ...]:
    """Normalize dialog filter strings/bare globs to satisfy `pywebview.util.parse_file_type` strictly."""
    if not file_types:
        return ("All files (*.*)",)

    def _clean_glob_token(tok: str) -> str | None:
        t = tok.strip()
        if not t:
            return None
        if t in ("*", "*.*"):
            return "*.*"
        if t.startswith("*."):
            ext = re.sub(r"[^\w]", "", t[2:])
            cand = f"*.{ext}" if ext else "*.*"
        elif t.startswith("."):
            ext = re.sub(r"[^\w]", "", t[1:])
            cand = f"*.{ext}" if ext else None
        else:
            ext = re.sub(r"[^\w]", "", t)
            cand = f"*.{ext}" if ext else None
        return cand if (cand and _PYWEBVIEW_SINGLE_GLOB_RE.match(cand)) else None

    normalized: list[str] = []
    bare_globs: list[str] = []
    for raw_entry in file_types:
        entry = str(raw_entry or "").strip()
        if not entry:
            continue
        if "(" in entry and entry.endswith(")"):
            desc_raw, _, glob_raw = entry.rpartition("(")
            glob_body = glob_raw[:-1]
            clean_desc = desc_raw.replace("&", " and ")
            clean_desc = re.sub(r"[^\w ]+", " ", clean_desc)
            clean_desc = re.sub(r"\s+", " ", clean_desc).strip() or "Files"
            globs = [
                cg
                for part in re.split(r"[;,\s]+", glob_body)
                if (cg := _clean_glob_token(part)) is not None
            ]
            if not globs:
                globs = ["*.*"]
            formatted = f"{clean_desc} ({';'.join(globs)})"
            if _PYWEBVIEW_FILE_TYPE_RE.match(formatted):
                normalized.append(formatted)
        else:
            for part in re.split(r"[;,\s]+", entry):
                cg = _clean_glob_token(part)
                if cg is not None and cg not in bare_globs:
                    bare_globs.append(cg)

    if bare_globs:
        normalized.insert(0, f"Supported Files ({';'.join(bare_globs)})")
        if not any("(*.*)" in item for item in normalized):
            normalized.append("All files (*.*)")

    return tuple(normalized) if normalized else ("All files (*.*)",)


def encode_picked_file_for_bridge(path: str | Path) -> tuple[str, str]:
    """Read `.torrent` as `__TORRENT_B64__:<b64>` or text list for `Bridge._handle_imported_file`."""
    p = Path(path)
    fs_p = _win_long_fs_path(p)
    if not (fs_p.is_file() if isinstance(fs_p, Path) else os.path.isfile(fs_p)):
        raise FileNotFoundError(f"Selected file could not be read: {p}")
    size = (fs_p.stat() if isinstance(fs_p, Path) else os.stat(fs_p)).st_size
    ext_low = p.suffix.lower()
    if ext_low == ".torrent":
        if size > MAX_TORRENT_IMPORT_BYTES:
            raise ValueError("Torrent file exceeds 32 MiB limit.")
        raw_t = _read_bounded_file(fs_p, MAX_TORRENT_IMPORT_BYTES)
        if len(raw_t) > MAX_TORRENT_IMPORT_BYTES:
            raise ValueError("Torrent file exceeds 32 MiB limit.")
        b64 = base64.b64encode(raw_t).decode("ascii")
        return f"__TORRENT_B64__:{b64}", p.name
    if ext_low in _NON_LINK_BINARY_EXTS:
        raise ValueError(f"Unsupported binary file type: {ext_low}")
    if size > MAX_TEXT_IMPORT_BYTES:
        raise ValueError("Link file exceeds 16 MiB limit.")
    raw_txt = _read_bounded_file(fs_p, MAX_TEXT_IMPORT_BYTES)
    if len(raw_txt) > MAX_TEXT_IMPORT_BYTES:
        raise ValueError("Link file exceeds 16 MiB limit.")
    decoded = decode_imported_link_bytes(raw_txt)
    if decoded is None:
        raise ValueError("Selected file appears to be binary rather than a text link list.")
    return decoded, p.name


_WIN_LOCAL_PATH_RE = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\)")


def _resolve_file_uri_to_path(raw_uri: str) -> Path:
    """Resolve Windows UNC (`file://server/share/...`), drive (`file:///C:/...`), and local `file://` URIs."""
    from urllib.request import url2pathname

    sp = urlsplit(raw_uri)
    host = (sp.netloc or "").strip()
    if host and host.lower() != "localhost":
        decoded_unc = unquote(sp.path or "")
        # `file://C:/Users/...` (two slashes instead of three) puts the drive letter in `netloc`;
        # handle it before UNC resolution so Windows `url2pathname("//C:/...")` doesn't turn it into `\\C:\...`.
        if len(host) == 2 and host[1] in (":", "|") and host[0].isalpha():
            return Path(f"{host[0]}:{decoded_unc}".replace("/", "\\"))
        raw_url_path = f"//{host}{sp.path}"
        if os.name == "nt":
            return Path(url2pathname(raw_url_path))
        rel_unc = decoded_unc.lstrip("/\\").replace("/", "\\")
        return Path(f"\\\\{host}\\{rel_unc}" if rel_unc else f"\\\\{host}")

    raw_url_path = sp.path or ""
    if os.name != "nt" and sys.platform == "win32":
        decoded_local = unquote(raw_url_path)
        if (
            len(decoded_local) >= 3
            and decoded_local[0] == "/"
            and decoded_local[1].isalpha()
            and decoded_local[2] in (":", "|")
        ):
            return Path(f"{decoded_local[1]}:{decoded_local[3:]}".replace("/", "\\"))
    return Path(url2pathname(raw_url_path))


def process_cli_arguments(window: Any, args: list[str]) -> None:
    """Stage `.torrent` files, link-list files, and URLs/magnets passed via CLI or single-instance IPC."""
    if not args:
        return
    collected: list[str] = []
    got_torrent = False
    seen_double_dash = False
    for raw_item in args:
        raw_arg = str(raw_item or "")
        stripped = raw_arg.strip()
        if not stripped:
            continue
        if not seen_double_dash:
            if stripped == "--":
                seen_double_dash = True
                continue
            if stripped.startswith("-"):
                continue
        low = stripped.lower()
        if low.startswith(_CLI_URL_PREFIXES):
            collected.append(stripped)
            continue
        is_file_uri = low.startswith("file://")
        if is_file_uri:
            try:
                cand_p = _resolve_file_uri_to_path(stripped)
            except Exception:  # noqa: BLE001
                continue
        else:
            cand_p = Path(raw_arg)

        fs_p = _win_long_fs_path(cand_p)
        is_existing_file = False
        is_existing_entry = False
        try:
            is_existing_file = fs_p.is_file() if isinstance(fs_p, Path) else os.path.isfile(fs_p)
            is_existing_entry = is_existing_file or (fs_p.exists() if isinstance(fs_p, Path) else os.path.exists(fs_p))
        except OSError:
            is_existing_file = False
            is_existing_entry = False

        if is_existing_file:
            try:
                size = (fs_p.stat() if isinstance(fs_p, Path) else os.stat(fs_p)).st_size
                ext_low = cand_p.suffix.lower()
                if ext_low == ".torrent":
                    if size <= MAX_TORRENT_IMPORT_BYTES:
                        raw_t = _read_bounded_file(fs_p, MAX_TORRENT_IMPORT_BYTES)
                        if len(raw_t) <= MAX_TORRENT_IMPORT_BYTES and window.bridge.grab_torrent_bytes(raw_t, str(cand_p)) > 0:
                            got_torrent = True
                    continue
                if ext_low not in _NON_LINK_BINARY_EXTS and size <= MAX_TEXT_IMPORT_BYTES:
                    raw_txt = _read_bounded_file(fs_p, MAX_TEXT_IMPORT_BYTES)
                    if len(raw_txt) <= MAX_TEXT_IMPORT_BYTES:
                        decoded = decode_imported_link_bytes(raw_txt)
                        if decoded is not None:
                            collected.append(decoded)
            except OSError:
                pass
            continue

        if is_existing_entry or is_file_uri or _WIN_LOCAL_PATH_RE.match(raw_arg):
            continue

        collected.append(raw_arg)

    if got_torrent:
        notify_torrent_staged_on_window(window)

    joined = "\n".join(collected)
    if joined.strip():
        window.bridge.grab_links_from_text(joined, source="cli")


class _PyWebViewJsApi:
    """JS-callable `window.pywebview.api` object forwarding messages cleanly into `Bridge`."""

    def __init__(self, win: "WinAetherWindow") -> None:
        self._win = win

    def post_message(self, raw_json: Any) -> None:
        parsed: dict[str, Any] | None = None
        if isinstance(raw_json, dict):
            parsed = raw_json
            raw = json.dumps(raw_json)
        elif isinstance(raw_json, str):
            raw = raw_json
            if '"window_begin_resize"' in raw or '"window_begin_drag"' in raw:
                try:
                    cand = json.loads(raw)
                    if isinstance(cand, dict):
                        parsed = cand
                except Exception:  # noqa: BLE001
                    parsed = None
        else:
            raw = json.dumps(raw_json)

        if parsed is not None and parsed.get("action") == "window_begin_drag":
            self._win.window_begin_drag()
            req_id = parsed.get("reqId")
            if req_id:
                self._win.bridge._reply(str(req_id), True, {})
            return

        if parsed is not None and parsed.get("action") == "window_begin_resize":
            payload = parsed.get("payload")
            edge = str(
                (payload.get("edge") if isinstance(payload, dict) else None)
                or parsed.get("edge")
                or ""
            )
            self._win.window_begin_resize(edge)
            req_id = parsed.get("reqId")
            if req_id:
                self._win.bridge._reply(str(req_id), True, {})
            return

        self._win.bridge.handle_message(raw)

    def start_move(self) -> bool:
        return self._win.start_move()

    def start_resize(self, edge: str) -> bool:
        return self._win.start_resize(str(edge or ""))


class _LoopbackServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = False
    daemon_threads = True

    def handle_error(self, request: object, client_address: object) -> None:
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionResetError, BrokenPipeError, TimeoutError)):
            return
        super().handle_error(request, client_address)  # type: ignore[arg-type]


class _LocalHostBridgeServer:
    """Loopback (`127.0.0.1`) server hosting token-gated UI assets & single-instance IPC handoff."""

    def __init__(
        self,
        *,
        on_handoff: Callable[[list[str]], None],
        ui_root: Path | None = None,
        instance_path: Path | None = None,
    ) -> None:
        self._on_handoff = on_handoff
        self._ui_root = (ui_root or resolve_bundle_root()).resolve()
        if ui_root is not None:
            cand_pkg_ui = (self._ui_root / "aether_dl" / "ui").resolve()
            cand_flat_ui = (self._ui_root / "ui").resolve()
            self._ui_dir = cand_flat_ui if (not cand_pkg_ui.is_dir() and cand_flat_ui.is_dir()) else cand_pkg_ui
        else:
            self._ui_dir = resolve_ui_index_path().resolve().parent
        self._assets_dir = (self._ui_root / "assets").resolve()
        self._instance_path = instance_path if instance_path is not None else instance_file_path()
        self.ipc_token = secrets.token_hex(24)
        self.ui_token = secrets.token_hex(16)
        self._httpd: _LoopbackServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    @property
    def ui_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/{self.ui_token}/aether_dl/ui/index.html"

    def start(self) -> int:
        outer = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            timeout = 5.0

            def setup(self) -> None:
                try:
                    self.request.settimeout(5.0)
                except OSError:
                    pass
                super().setup()

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                if urlsplit(self.path).path != "/__ipc/handoff":
                    self.send_error(404)
                    return
                tok = self.headers.get("X-Aether-Token", "")
                if not secrets.compare_digest(tok, outer.ipc_token):
                    self.send_error(403)
                    return
                try:
                    length = int(self.headers.get("Content-Length") or "0")
                except ValueError:
                    length = 0
                if length < 0 or length > 1024 * 1024:
                    self.send_error(413)
                    return
                raw = self.rfile.read(length) if length > 0 else b"{}"
                try:
                    body = json.loads(raw.decode("utf-8", errors="replace"))
                    args = [str(a) for a in (body.get("args") or []) if isinstance(a, (str, int, float))]
                except Exception:  # noqa: BLE001
                    self.send_error(400)
                    return
                threading.Thread(
                    target=outer._on_handoff,
                    args=(args,),
                    name="aether-win-ipc-handoff",
                    daemon=True,
                ).start()
                resp = b'{"ok":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

            def _serve_asset(self, *, send_body: bool) -> None:
                rel_raw = unquote(urlsplit(self.path).path).lstrip("/")
                if "\x00" in rel_raw:
                    self.send_error(400)
                    return
                seg0, sep, sub_rel = rel_raw.partition("/")
                if not sep or not secrets.compare_digest(seg0, outer.ui_token):
                    self.send_error(403)
                    return
                target: Path | None = None
                if sub_rel.startswith("aether_dl/ui/"):
                    leaf = sub_rel[len("aether_dl/ui/") :]
                    if "\\" not in leaf and ":" not in leaf and "\x00" not in leaf:
                        try:
                            cand = (outer._ui_dir / leaf).resolve()
                            if cand.is_relative_to(outer._ui_dir):
                                target = cand
                        except (OSError, ValueError):
                            target = None
                elif sub_rel.startswith("assets/"):
                    leaf = sub_rel[len("assets/") :]
                    if "\\" not in leaf and ":" not in leaf and "\x00" not in leaf:
                        try:
                            cand = (outer._assets_dir / leaf).resolve()
                            if cand.is_relative_to(outer._assets_dir):
                                target = cand
                        except (OSError, ValueError):
                            target = None
                if target is None or not target.is_file():
                    self.send_error(404)
                    return

                data = target.read_bytes()
                ext_low = target.suffix.lower()
                if target == (outer._ui_dir / "index.html").resolve():
                    html_txt = data.decode("utf-8", errors="replace")
                    shim_tag = f"<script>{WEBKIT_SHIM_JS}</script>"
                    if "<head>" in html_txt:
                        html_txt = html_txt.replace("<head>", f"<head>\n  {shim_tag}", 1)
                    else:
                        html_txt = f"{shim_tag}\n{html_txt}"
                    data = html_txt.encode("utf-8")
                    ctype: str | None = "text/html; charset=utf-8"
                elif ext_low == ".js":
                    ctype = "application/javascript; charset=utf-8"
                elif ext_low == ".css":
                    ctype = "text/css; charset=utf-8"
                elif ext_low == ".json":
                    ctype = "application/json; charset=utf-8"
                elif ext_low == ".png":
                    ctype = "image/png"
                elif ext_low == ".webp":
                    ctype = "image/webp"
                elif ext_low == ".svg":
                    ctype = "image/svg+xml"
                elif ext_low == ".ico":
                    ctype = "image/x-icon"
                elif ext_low == ".woff2":
                    ctype = "font/woff2"
                else:
                    ctype, _ = mimetypes.guess_type(str(target))

                self.send_response(200)
                self.send_header("Content-Type", ctype or "application/octet-stream")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                if send_body:
                    self.wfile.write(data)

            def do_GET(self) -> None:  # noqa: N802
                self._serve_asset(send_body=True)

            def do_HEAD(self) -> None:  # noqa: N802
                self._serve_asset(send_body=False)

        self._httpd = _LoopbackServer(("127.0.0.1", 0), _Handler)
        self.port = int(self._httpd.server_address[1])
        self._write_instance_file()
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            name="aether-win-loopback",
            daemon=True,
        )
        self._thread.start()
        return self.port

    def _write_instance_file(self) -> None:
        tmp = self._instance_path.parent / f".instance.{uuid.uuid4().hex[:8]}.tmp"
        try:
            self._instance_path.parent.mkdir(parents=True, exist_ok=True)
            payload = json.dumps(
                {"pid": os.getpid(), "port": self.port, "token": self.ipc_token},
                indent=2,
            )
            tmp.write_text(payload, encoding="utf-8")
            os.replace(tmp, self._instance_path)
        except OSError:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass

    def stop(self) -> None:
        httpd = self._httpd
        self._httpd = None
        if httpd is not None:
            try:
                httpd.shutdown()
            except Exception:  # noqa: BLE001
                pass
            try:
                httpd.server_close()
            except Exception:  # noqa: BLE001
                pass
        try:
            if self._instance_path.is_file():
                meta = json.loads(self._instance_path.read_text(encoding="utf-8", errors="ignore"))
                if meta.get("token") == self.ipc_token:
                    self._instance_path.unlink(missing_ok=True)
        except Exception:  # noqa: BLE001
            pass


def try_handoff_to_running_instance(
    argv: list[str] | None = None,
    *,
    instance_path: Path | None = None,
    timeout: float = 1.2,
) -> bool:
    """Forward CLI arguments to an already-running AetherDL instance and focus its window."""
    inst_file = instance_path if instance_path is not None else instance_file_path()
    if not inst_file.is_file():
        return False
    try:
        meta = json.loads(inst_file.read_text(encoding="utf-8", errors="ignore"))
        port = int(meta.get("port") or 0)
        token = str(meta.get("token") or "")
    except Exception:  # noqa: BLE001
        return False
    if port <= 0 or port > 65535 or not token:
        return False

    raw_args = list((argv or [])[1:])
    args: list[str] = []
    seen_double_dash = False
    for raw_arg in raw_args:
        s = str(raw_arg or "")
        st = s.strip()
        if not seen_double_dash and st == "--":
            seen_double_dash = True
            args.append(s)
            continue
        if (
            st
            and (seen_double_dash or not st.startswith("-"))
            and "://" not in st
            and not st.lower().startswith(("magnet:", "mega:"))
        ):
            try:
                cand = Path(s if seen_double_dash else st)
                cand_fs = _win_long_fs_path(cand)
                if not cand.is_absolute() and os.path.exists(cand_fs):
                    s = str(cand.resolve())
            except OSError:
                pass
        args.append(s)
    body = json.dumps({"args": args}).encode("utf-8")
    conn: http.client.HTTPConnection | None = None
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        conn.request(
            "POST",
            "/__ipc/handoff",
            body=body,
            headers={
                "Content-Type": "application/json",
                "Content-Length": str(len(body)),
                "X-Aether-Token": token,
            },
        )
        resp = conn.getresponse()
        raw = resp.read(4096)
        if resp.status == 200:
            parsed = json.loads(raw.decode("utf-8", errors="ignore") or "{}")
            return bool(parsed.get("ok"))
    except Exception:  # noqa: BLE001
        return False
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:  # noqa: BLE001
                pass
    return False


class WinAetherWindow:
    """Frameless Windows 10/11 Edge WebView2 desktop window implementing the unified `AetherWindow` contract."""

    def __init__(
        self,
        *,
        db: Database | None = None,
        start_background_services: bool = True,
        instance_path: Path | None = None,
    ) -> None:
        self._resources_shut_down = False
        self._restart_requested = False
        self._is_maximized = False
        self._is_fullscreen = False
        self._is_tiled = False
        self._view_lock = threading.Lock()
        self._pending_view: str = ""
        self._pending_toasts: list[dict[str, Any]] = []
        self._ui_initialized: bool = False
        self._wv_window: Any = None
        self._hwnd: int = 0
        self._app_mutex_handle: int = 0
        self._defer_mutex_release: bool = False
        self._webview_loaded = threading.Event()
        self._stop_event = threading.Event()
        self._js_api = _PyWebViewJsApi(self)

        # Clipboard state (Win32 sequence-number change detector + fallback buffer)
        self._clip_lock = threading.Lock()
        self._last_clip_hash = ""
        self._last_clip_seq: int | None = None
        self._clip_seeded = False
        self._fallback_clipboard_text: str = ""
        self._clip_enabled_ev = threading.Event()
        self._clip_thread: threading.Thread | None = None

        # FIFO non-blocking UI dispatch queue so Bridge.emit_event/_reply never block transfer workers
        self._ui_queue: queue.SimpleQueue[Callable[[], Any] | None] = queue.SimpleQueue()
        self._ui_dispatch_thread: threading.Thread | None = None

        # Bounded coalescing queue + single worker for native Windows toast notifications
        self._notif_lock = threading.Lock()
        self._notif_queue: queue.Queue[tuple[str, str] | None] = queue.Queue(maxsize=4)
        self._notif_thread: threading.Thread | None = None

        self.db = db if db is not None else Database()
        self.settings = self.db.load_settings()
        self.downloader = DownloadManager(self.db, self.settings)
        self.bridge = Bridge(self, self.db, self.downloader, self.settings)  # type: ignore[arg-type]
        self.capture_manager = CaptureSessionManager(self, self.bridge)

        self._loopback: _LocalHostBridgeServer | None = None
        self._instance_path = instance_path

        if start_background_services:
            _ensure_win_aumid_registered(APP_ID, APP_NAME)
            self._start_ui_dispatcher()
            self.set_clipboard_monitor(bool(self.settings.clipboard_monitor))

    def _start_ui_dispatcher(self) -> None:
        if self._ui_dispatch_thread is not None and self._ui_dispatch_thread.is_alive():
            return

        def _worker() -> None:
            while not self._stop_event.is_set():
                fn = self._ui_queue.get()
                if fn is None:
                    break
                try:
                    fn()
                except Exception:  # noqa: BLE001
                    pass

        self._ui_dispatch_thread = threading.Thread(
            target=_worker,
            name="aether-win-ui-dispatch",
            daemon=True,
        )
        self._ui_dispatch_thread.start()

    def run_on_main_thread(self, callback: Callable[[], Any]) -> None:
        """Schedule `callback` asynchronously in strict FIFO order without blocking transfer threads."""
        if self._resources_shut_down:
            return
        if self._ui_dispatch_thread is not None and self._ui_dispatch_thread.is_alive():
            self._ui_queue.put(callback)
        else:
            try:
                callback()
            except Exception:  # noqa: BLE001
                pass

    def eval_js(self, code: str) -> bool:
        """Evaluate JavaScript safely on the Edge WebView2 instance without blocking the WinForms STA thread."""
        wv_win = self._wv_window
        if wv_win is None or self._resources_shut_down:
            return False
        try:
            run_js_fn = getattr(wv_win, "run_js", None)
            if callable(run_js_fn) and not hasattr(run_js_fn, "_mock_name"):
                run_js_fn(code)
            else:
                wv_win.evaluate_js(code)
        except Exception:  # noqa: BLE001
            pass
        return False

    def create_webview_window(self, url: str | None = None) -> Any:
        """Instantiate the frameless `pywebview` window and attach lifecycle & state listeners."""
        if webview is None:
            raise RuntimeError(
                "pywebview is required on Windows (pip install -r requirements-windows.txt)."
            )
        target_url = url or resolve_ui_index_path().as_uri()
        bg_color = "#080b12" if getattr(self.settings, "theme", "dark") != "light" else "#f3f6fb"
        self._wv_window = webview.create_window(
            APP_NAME,
            url=target_url,
            js_api=self._js_api,
            width=1340,
            height=860,
            min_size=(960, 640),
            frameless=True,
            easy_drag=False,
            background_color=bg_color,
        )
        events = getattr(self._wv_window, "events", None)
        if events is not None:
            for ev_name, handler in (
                ("before_load", self._on_before_load),
                ("loaded", self._on_loaded),
                ("maximized", self._on_maximized_event),
                ("restored", self._on_restored_event),
                ("resized", self._on_resized_event),
                ("closed", self._on_closed_event),
            ):
                ev_obj = getattr(events, ev_name, None)
                if ev_obj is not None:
                    try:
                        ev_obj += handler
                    except Exception:  # noqa: BLE001
                        pass
        return self._wv_window

    def _resolve_hwnd(self) -> int:
        if self._hwnd:
            return self._hwnd
        wv_win = self._wv_window
        if wv_win is not None:
            native = getattr(wv_win, "native", None)
            handle = getattr(native, "Handle", None) if native is not None else None
            if handle is not None:
                try:
                    val = _ptr_val(handle.ToInt64() if hasattr(handle, "ToInt64") else int(handle))
                    if val:
                        self._hwnd = val
                        return val
                except Exception:  # noqa: BLE001
                    pass
        windll = getattr(ctypes, "windll", None)
        if windll is None or not hasattr(windll, "user32"):
            return 0
        u32 = windll.user32
        try:
            find_w = _bind_win32(u32.FindWindowW, [ctypes.c_wchar_p, ctypes.c_wchar_p], ctypes.c_void_p)
            found = _ptr_val(find_w(None, APP_NAME))
            if found:
                pid = ctypes.c_uint32(0)
                get_win_tid = _bind_win32(
                    u32.GetWindowThreadProcessId,
                    [ctypes.c_void_p, ctypes.c_void_p],
                    ctypes.c_uint32,
                )
                get_win_tid(ctypes.c_void_p(found), ctypes.byref(pid))
                if int(pid.value) == os.getpid():
                    self._hwnd = found
                    return found
        except Exception:  # noqa: BLE001
            pass
        return 0

    def _sync_dom_maximized_dataset(self, is_max: bool) -> None:
        flag_js = "true" if is_max else "false"
        code = (
            "if(window.__aetherSetMaximizedState){"
            f"window.__aetherSetMaximizedState({flag_js});"
            "}else if(typeof document!=='undefined'&&document.documentElement){"
            f"if(document.documentElement.dataset)document.documentElement.dataset.maximized='{flag_js}';"
            f"if(document.documentElement.classList)document.documentElement.classList.toggle('is-maximized',{flag_js});"
            "}"
        )
        # Never invoke evaluate_js synchronously inside WinForms STA callbacks (before_load/loaded/resized),
        # as pywebview's EdgeChromium evaluate_js waits on a Semaphore whose continuation runs on the STA thread.
        self.run_on_main_thread(lambda js=code: self.eval_js(js))

    def _on_before_load(self, *_args: object) -> None:
        # _LocalHostBridgeServer already embeds WEBKIT_SHIM_JS in <head>; avoid synchronous STA evaluate_js deadlocks.
        if self._loopback is None:
            self.run_on_main_thread(lambda: self.eval_js(WEBKIT_SHIM_JS))

    def _on_loaded(self, *_args: object) -> None:
        self._webview_loaded.set()
        self.run_on_main_thread(lambda: self.eval_js(WEBKIT_SHIM_JS))
        hwnd = self._resolve_hwnd()
        zoomed = win32_is_window_maximized(hwnd) if hwnd else None
        if zoomed is not None:
            self._update_maximized_state(zoomed, force=True)
        else:
            if hwnd:
                apply_win11_dwm_attributes(
                    hwnd,
                    dark_mode=(getattr(self.settings, "theme", "dark") != "light"),
                    rounded=(not self._is_maximized),
                )
            self._sync_dom_maximized_dataset(self._is_maximized)

    def _on_maximized_event(self, *_args: object) -> None:
        self._update_maximized_state(True)

    def _on_restored_event(self, *_args: object) -> None:
        self._update_maximized_state(False)

    def _on_resized_event(self, *_args: object) -> None:
        """Detect Win32 Aero-Snap / Win+Up / caption double-click maximize & restore via `IsZoomed(hwnd)`."""
        hwnd = self._resolve_hwnd()
        zoomed = win32_is_window_maximized(hwnd)
        if zoomed is not None:
            self._update_maximized_state(zoomed)

    def _on_closed_event(self, *_args: object) -> None:
        self._shutdown_resources(release_mutex=not self._defer_mutex_release)

    def _update_maximized_state(self, is_max: bool, *, force: bool = False) -> None:
        target = bool(is_max)
        changed = target != self._is_maximized
        self._is_maximized = target
        if not changed and not force:
            return
        hwnd = self._resolve_hwnd()
        if hwnd:
            apply_win11_dwm_attributes(
                hwnd,
                dark_mode=(getattr(self.settings, "theme", "dark") != "light"),
                rounded=(not self._is_maximized),
            )
        self._sync_dom_maximized_dataset(self._is_maximized)
        if changed:
            self.bridge.emit_event(
                "window_state_changed",
                {
                    "maximized": self._is_maximized,
                    "fullscreen": bool(self._is_fullscreen),
                    "tiled": bool(self._is_tiled),
                },
            )

    def focus_window(self) -> None:
        """Restore and foreground the window when a second CLI invocation hands off links."""
        hwnd = self._resolve_hwnd()
        wv_win = self._wv_window
        if not hwnd and wv_win is not None and not self._is_maximized:
            fn = getattr(wv_win, "restore", None)
            if callable(fn):
                try:
                    fn()
                except Exception:  # noqa: BLE001
                    pass
        windll = getattr(ctypes, "windll", None)
        if hwnd and windll is not None and hasattr(windll, "user32"):
            hwnd_ptr = ctypes.c_void_p(_ptr_val(hwnd))
            try:
                u32 = windll.user32
                k32 = getattr(windll, "kernel32", None)
                is_iconic = _bind_win32(u32.IsIconic, [ctypes.c_void_p], ctypes.c_int)
                show_win = _bind_win32(u32.ShowWindow, [ctypes.c_void_p, ctypes.c_int], ctypes.c_int)
                set_fg = _bind_win32(u32.SetForegroundWindow, [ctypes.c_void_p], ctypes.c_int)

                if is_iconic(hwnd_ptr):
                    show_win(hwnd_ptr, SW_RESTORE)

                fg_tid = 0
                cur_tid = 0
                get_fg = getattr(u32, "GetForegroundWindow", None)
                get_win_tid = getattr(u32, "GetWindowThreadProcessId", None)
                attach_fn = getattr(u32, "AttachThreadInput", None)
                if callable(get_fg) and callable(get_win_tid) and callable(attach_fn):
                    _bind_win32(get_fg, [], ctypes.c_void_p)
                    _bind_win32(get_win_tid, [ctypes.c_void_p, ctypes.c_void_p], ctypes.c_uint32)
                    _bind_win32(attach_fn, [ctypes.c_uint32, ctypes.c_uint32, ctypes.c_int], ctypes.c_int)
                    fg_hwnd = _ptr_val(get_fg())
                    if fg_hwnd and fg_hwnd != _ptr_val(hwnd):
                        fg_tid = int(get_win_tid(ctypes.c_void_p(fg_hwnd), None) or 0)
                    if k32 is not None and hasattr(k32, "GetCurrentThreadId"):
                        get_cur_tid = _bind_win32(k32.GetCurrentThreadId, [], ctypes.c_uint32)
                        cur_tid = int(get_cur_tid() or 0)

                attached = False
                if cur_tid and fg_tid and cur_tid != fg_tid and callable(attach_fn):
                    attached = bool(attach_fn(cur_tid, fg_tid, 1))
                try:
                    set_fg(hwnd_ptr)
                finally:
                    if attached and callable(attach_fn):
                        attach_fn(cur_tid, fg_tid, 0)
            except Exception:  # noqa: BLE001
                pass

    # ---------------- Window Controls (both Bridge & short alias names) ----------------
    def minimize(self) -> bool:
        if self._wv_window is not None:
            try:
                self._wv_window.minimize()
            except Exception:  # noqa: BLE001
                pass
        return False

    def window_minimize(self) -> bool:
        return self.minimize()

    def toggle_maximize(self) -> bool:
        wv_win = self._wv_window
        if wv_win is None:
            return False
        hwnd = self._resolve_hwnd()
        zoomed = win32_is_window_maximized(hwnd)
        if zoomed is not None and zoomed != self._is_maximized:
            self._is_maximized = zoomed
        target_max = not self._is_maximized
        try:
            if target_max:
                wv_win.maximize()
            else:
                wv_win.restore()
            self._update_maximized_state(target_max)
        except Exception:  # noqa: BLE001
            pass
        return False

    def window_toggle_maximize(self) -> bool:
        return self.toggle_maximize()

    def close(self) -> bool:
        self._shutdown_resources(release_mutex=not self._defer_mutex_release)
        if self._wv_window is not None:
            try:
                self._wv_window.destroy()
            except Exception:  # noqa: BLE001
                pass
        return False

    def window_close(self) -> bool:
        return self.close()

    def _post_nc_lbuttondown(self, ht_code: int) -> bool:
        """Release mouse capture (attaching Win32 thread input when called off-UI-thread) and post `WM_NCLBUTTONDOWN`."""
        hwnd = self._resolve_hwnd()
        hwnd_addr = _ptr_val(hwnd)
        windll = getattr(ctypes, "windll", None)
        if not hwnd_addr or windll is None or not hasattr(windll, "user32"):
            return False
        u32 = windll.user32
        k32 = getattr(windll, "kernel32", None)
        try:
            async_key_fn = getattr(u32, "GetAsyncKeyState", None)
            if callable(async_key_fn):
                _bind_win32(async_key_fn, [ctypes.c_int], ctypes.c_short)
                # Verify primary or swapped left mouse button (VK_LBUTTON=0x01 / VK_RBUTTON=0x02) is still held
                l_down = int(async_key_fn(0x01)) & 0x8000
                r_down = int(async_key_fn(0x02)) & 0x8000
                if not (l_down or r_down):
                    return False

            cur_tid = 0
            win_tid = 0
            if k32 is not None and hasattr(k32, "GetCurrentThreadId"):
                get_cur_tid = _bind_win32(k32.GetCurrentThreadId, [], ctypes.c_uint32)
                cur_tid = int(get_cur_tid() or 0)
            if hasattr(u32, "GetWindowThreadProcessId"):
                get_win_tid = _bind_win32(
                    u32.GetWindowThreadProcessId,
                    [ctypes.c_void_p, ctypes.c_void_p],
                    ctypes.c_uint32,
                )
                win_tid = int(get_win_tid(ctypes.c_void_p(hwnd_addr), None) or 0)

            attached = False
            attach_fn = getattr(u32, "AttachThreadInput", None)
            if cur_tid and win_tid and cur_tid != win_tid and attach_fn is not None:
                _bind_win32(attach_fn, [ctypes.c_uint32, ctypes.c_uint32, ctypes.c_int], ctypes.c_int)
                attached = bool(attach_fn(cur_tid, win_tid, 1))
            try:
                rel_cap = _bind_win32(u32.ReleaseCapture, [], ctypes.c_int)
                rel_cap()
            finally:
                if attached and attach_fn is not None:
                    attach_fn(cur_tid, win_tid, 0)

            post = _bind_win32(
                u32.PostMessageW,
                [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_size_t, ctypes.c_ssize_t],
                ctypes.c_int,
            )
            post(ctypes.c_void_p(hwnd_addr), WM_NCLBUTTONDOWN, ht_code, 0)
        except Exception:  # noqa: BLE001
            pass
        return False

    def start_move(self) -> bool:
        """Initiate native Win32 caption drag (preserving Aero Snap & Win11 Snap Layouts)."""
        if self._is_fullscreen:
            return False
        return self._post_nc_lbuttondown(HTCAPTION)

    def window_begin_drag(self) -> bool:
        return self.start_move()

    def start_resize(self, edge: str) -> bool:
        """Initiate native Win32 8-direction border/corner resize."""
        if self._is_maximized or self._is_fullscreen:
            return False
        zoomed = win32_is_window_maximized(self._resolve_hwnd())
        if zoomed:
            self._update_maximized_state(True)
            return False
        ht = _RESIZE_EDGE_HT.get((edge or "").strip().lower())
        if ht is None:
            return False
        return self._post_nc_lbuttondown(ht)

    def window_begin_resize(self, edge: str) -> bool:
        return self.start_resize(edge)

    def set_theme_bg(self, theme: str) -> bool:
        hwnd = self._resolve_hwnd()
        if hwnd:
            apply_win11_dwm_attributes(
                hwnd,
                dark_mode=(str(theme or "dark").lower() != "light"),
                rounded=(not self._is_maximized),
            )
        return False

    # ---------------- Clipboard Read / Write & Zero-Overhead Sequence Monitor ----------------
    def _read_clipboard_sync(
        self,
        *,
        max_bytes: int = _DEFAULT_CLIPBOARD_MAX_BYTES,
        raise_on_busy: bool = False,
    ) -> str | None:
        call_kw: dict[str, Any] = {}
        if max_bytes != _DEFAULT_CLIPBOARD_MAX_BYTES and callable_accepts_kwarg(
            win32_read_clipboard_unicode, "max_bytes"
        ):
            call_kw["max_bytes"] = max_bytes
        if raise_on_busy and callable_accepts_kwarg(win32_read_clipboard_unicode, "raise_on_busy"):
            call_kw["raise_on_busy"] = True
        win_txt = win32_read_clipboard_unicode(**call_kw)
        if win_txt is not None:
            return win_txt
        windll = getattr(ctypes, "windll", None)
        if windll is not None and hasattr(windll, "user32"):
            # On Windows, an empty/non-text clipboard returns None directly without spinning up Tk
            return None
        with self._clip_lock:
            return self._fallback_clipboard_text or None

    def copy_to_clipboard(self, text: str) -> None:
        clean = str(text or "")
        digest = hashlib.sha256(clean.encode("utf-8", errors="ignore")).hexdigest()
        with self._clip_lock:
            self._last_clip_hash = digest
            self._clip_seeded = True
            self._fallback_clipboard_text = clean
        if win32_write_clipboard_unicode(clean):
            with self._clip_lock:
                self._last_clip_seq = _win32_clipboard_seq()

    def read_clipboard_text(self, callback: Callable[[str | None], None]) -> None:
        def _worker() -> None:
            try:
                txt = self._read_clipboard_sync(max_bytes=MAX_TEXT_IMPORT_BYTES)
            except Exception:  # noqa: BLE001
                txt = None
            callback(txt)

        threading.Thread(target=_worker, name="aether-win-clip-read", daemon=True).start()

    def _poll_clipboard_once(self) -> None:
        """Perform a single clipboard sequence check (exposed for deterministic unit testing)."""
        if not bool(getattr(self.settings, "clipboard_monitor", False)):
            return
        seq = _win32_clipboard_seq()
        with self._clip_lock:
            if seq is not None and self._clip_seeded and seq == self._last_clip_seq:
                return

        try:
            text = self._read_clipboard_sync(raise_on_busy=True)
        except _ClipboardBusyError:
            # Transient Win32 OpenClipboard contention: leave _last_clip_seq uncommitted so the next poll retries.
            return

        if not text or len(text) > 512_000:
            with self._clip_lock:
                self._last_clip_seq = seq
                self._clip_seeded = True
                if not text:
                    self._last_clip_hash = ""
            return

        digest = hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()
        with self._clip_lock:
            self._last_clip_seq = seq
            if not self._clip_seeded:
                self._clip_seeded = True
                self._last_clip_hash = digest
                return
            if digest == self._last_clip_hash:
                return
            self._last_clip_hash = digest

        urls = extract_urls(text)
        if urls:
            self.bridge.grab_links_from_text("\n".join(urls), source="clipboard")

    def seed_clipboard_monitor(self) -> bool:
        """Seed current clipboard hash & Win32 sequence number so pre-existing clipboard text isn't re-grabbed."""
        seq = _win32_clipboard_seq()
        try:
            txt = self._read_clipboard_sync(raise_on_busy=True)
        except _ClipboardBusyError:
            return False
        digest = hashlib.sha256(txt.encode("utf-8", errors="ignore")).hexdigest() if txt else ""
        with self._clip_lock:
            self._last_clip_seq = seq
            self._last_clip_hash = digest
            self._clip_seeded = True
        return False

    def set_clipboard_monitor(self, enabled: bool) -> bool:
        self.settings.clipboard_monitor = bool(enabled)
        if not enabled:
            self._clip_enabled_ev.clear()
            return False
        self.seed_clipboard_monitor()
        self._clip_enabled_ev.set()
        if self._clip_thread is None or not self._clip_thread.is_alive():
            def _loop() -> None:
                while not self._stop_event.is_set():
                    if not self._clip_enabled_ev.wait(timeout=1.0):
                        continue
                    if self._stop_event.wait(0.6):
                        break
                    if not self._clip_enabled_ev.is_set():
                        continue
                    try:
                        self._poll_clipboard_once()
                    except Exception:  # noqa: BLE001
                        pass

            self._clip_thread = threading.Thread(
                target=_loop,
                name="aether-win-clip-mon",
                daemon=True,
            )
            self._clip_thread.start()
        return False

    # ---------------- Native File & Folder Dialogs ----------------
    @staticmethod
    def _dialog_mode(kind: str) -> Any:
        if webview is not None:
            fd_enum = getattr(webview, "FileDialog", None)
            if fd_enum is not None:
                attr = "FOLDER" if kind == "folder" else "OPEN"
                if hasattr(fd_enum, attr):
                    return getattr(fd_enum, attr)
            legacy_attr = "FOLDER_DIALOG" if kind == "folder" else "OPEN_DIALOG"
            if hasattr(webview, legacy_attr):
                return getattr(webview, legacy_attr)
        return 20 if kind == "folder" else 10

    def _open_native_dialog(
        self,
        kind: str,
        *,
        directory: str = "",
        file_types: tuple[str, ...] = (),
    ) -> str | None:
        wv_win = self._wv_window
        if wv_win is None:
            return None
        kwargs: dict[str, Any] = {}
        if directory and Path(directory).exists():
            kwargs["directory"] = str(directory)
        if kind != "folder" and file_types:
            kwargs["file_types"] = _normalize_pywebview_file_types(file_types)
        try:
            res = wv_win.create_file_dialog(self._dialog_mode(kind), **kwargs)
        except Exception:  # noqa: BLE001
            return None
        if not res:
            return None
        if isinstance(res, (list, tuple)):
            return str(res[0]) if res[0] else None
        return str(res)

    def pick_folder(self, initial_dir: str, callback: Callable[[str | None], None]) -> None:
        def _worker() -> None:
            chosen = self._open_native_dialog("folder", directory=initial_dir)
            callback(chosen)

        threading.Thread(target=_worker, name="aether-win-pick-dir", daemon=True).start()

    def pick_file(
        self,
        title: str,
        patterns: list[str] | None,
        callback: Callable[..., Any],
    ) -> None:
        """Open native file dialog and pass `.torrent` (`__TORRENT_B64__:`) or UTF-8 link text to `callback`."""
        _ = title
        ftypes = tuple(patterns or ("All files (*.*)",))

        def _deliver(content: str | None, fname: str | None) -> None:
            try:
                params = list(inspect.signature(callback).parameters.values())
                accepts_two = any(
                    p.kind == inspect.Parameter.VAR_POSITIONAL for p in params
                ) or len(
                    [
                        p
                        for p in params
                        if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
                    ]
                ) >= 2
            except (TypeError, ValueError):
                accepts_two = True
            if accepts_two:
                callback(content, fname)
            else:
                callback(content)

        def _worker() -> None:
            chosen = self._open_native_dialog("open", file_types=ftypes)
            if not chosen:
                _deliver(None, None)
                return
            chosen_p = Path(chosen)
            try:
                chosen_fs = _win_long_fs_path(chosen_p)
                chosen_sz = (chosen_fs.stat() if isinstance(chosen_fs, Path) else os.stat(chosen_fs)).st_size
                if chosen_p.suffix.lower() == ".torrent" and chosen_sz > 1024 * 1024:
                    # Stream large (>1 MiB) torrents via __FILE_PATH__ marker to avoid base64-buffering up to 32 MiB.
                    _deliver(f"__FILE_PATH__:{chosen}", chosen_p.name)
                    return
            except OSError:
                pass
            try:
                encoded, fname = encode_picked_file_for_bridge(chosen)
            except Exception:  # noqa: BLE001
                # Fall back to __FILE_PATH__ marker so Bridge surfaces the exact size/read error cleanly
                _deliver(f"__FILE_PATH__:{chosen}", chosen_p.name)
                return
            _deliver(encoded, fname)

        threading.Thread(target=_worker, name="aether-win-pick-file", daemon=True).start()

    def pick_text_file(self, callback: Callable[[str | None, str | None], None]) -> None:
        self.pick_file(
            "Import Link List or Torrent (.txt / .torrent)",
            ["Link and Torrent Files (*.txt;*.urls;*.list;*.torrent)", "All files (*.*)"],
            callback,
        )

    def pick_cookies_file(self, callback: Callable[[str | None], None]) -> None:
        def _worker() -> None:
            chosen = self._open_native_dialog(
                "open",
                file_types=("Cookies (*.txt;*.cookies)", "All files (*.*)"),
            )
            callback(chosen)

        threading.Thread(target=_worker, name="aether-win-pick-cookies", daemon=True).start()

    # ---------------- Native Windows Toast Notifications ----------------
    def _ensure_notif_worker(self) -> None:
        with self._notif_lock:
            if self._notif_thread is not None and self._notif_thread.is_alive():
                return
            if self._resources_shut_down:
                return
            t = threading.Thread(target=self._notif_worker_loop, name="aether-win-toast", daemon=True)
            self._notif_thread = t
            t.start()

    def _notif_worker_loop(self) -> None:
        encoded_cmd = base64.b64encode(_PS_TOAST_SCRIPT.encode("utf-16-le")).decode("ascii")
        while not self._stop_event.is_set():
            item = self._notif_queue.get()
            if item is None:
                break
            clean_title, clean_body = item
            dropped = 0
            while True:
                try:
                    nxt = self._notif_queue.get_nowait()
                except queue.Empty:
                    break
                if nxt is None:
                    return
                clean_title, clean_body = nxt
                dropped += 1
            if dropped > 0 and clean_body:
                clean_body = f"{clean_body} (+{dropped} more)"[:400]
            try:
                env = os.environ.copy()
                env["AETHER_APP_ID"] = APP_ID
                env["AETHER_NOTIF_TITLE"] = clean_title
                env["AETHER_NOTIF_BODY"] = clean_body
                ps_exe = _win_system_exe(
                    "System32",
                    "WindowsPowerShell",
                    "v1.0",
                    "powershell.exe",
                    fallback="powershell.exe",
                )
                subprocess.run(
                    [
                        ps_exe,
                        "-NoProfile",
                        "-NonInteractive",
                        "-WindowStyle",
                        "Hidden",
                        "-EncodedCommand",
                        encoded_cmd,
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    stdin=subprocess.DEVNULL,
                    env=env,
                    timeout=6.0,
                    check=False,
                    creationflags=CREATE_NO_WINDOW,
                )
            except Exception:  # noqa: BLE001 - never raise if notifications or PowerShell are disabled
                pass

    def send_notification(self, title: str, body: str) -> None:
        if self._resources_shut_down or not bool(getattr(self.settings, "notifications", True)):
            return
        clean_title = str(title or APP_NAME)[:200]
        clean_body = str(body or "")[:400]
        with self._notif_lock:
            if self._resources_shut_down:
                return
            if self._notif_thread is None or not self._notif_thread.is_alive():
                t = threading.Thread(target=self._notif_worker_loop, name="aether-win-toast", daemon=True)
                self._notif_thread = t
                t.start()
            while True:
                try:
                    self._notif_queue.put_nowait((clean_title, clean_body))
                    break
                except queue.Full:
                    try:
                        self._notif_queue.get_nowait()
                    except queue.Empty:
                        pass

    # ---------------- Capture Browser Integration (Edge / Chrome / Brave CDP) ----------------
    def open_capture_window(
        self,
        url: str,
        *,
        save_dir: str = "",
        grabbed_id: str = "",
        replace_download_id: str = "",
        hidden_first: bool = False,
        unwrap_mode: bool = False,
        skip_preintercept: bool = False,
        route_spec: Any = None,
        chromium_proxy_endpoint: tuple[str, str, str] | None = None,
    ) -> None:
        open_window_capture_session(
            self,
            url,
            save_dir=save_dir,
            grabbed_id=grabbed_id,
            replace_download_id=replace_download_id,
            hidden_first=hidden_first,
            unwrap_mode=unwrap_mode,
            skip_preintercept=skip_preintercept,
            route_spec=route_spec,
            chromium_proxy_endpoint=chromium_proxy_endpoint,
        )

    def clear_capture_session(self, callback: Callable[[], None] | None = None) -> None:
        self.capture_manager.clear_session_data(on_done=callback)

    # ---------------- Lifecycle, Shutdown & Clean Windows Restart ----------------
    def _release_app_mutex(self) -> None:
        handle = self._app_mutex_handle
        if handle:
            self._app_mutex_handle = 0
            release_windows_app_mutex(handle)

    def _shutdown_resources(self, *, release_mutex: bool = True) -> None:
        """Idempotently release loopback IPC, clipboard thread, capture browser, download engines & SQLite DB."""
        already_shut_down = False
        with self._notif_lock:
            if self._resources_shut_down:
                already_shut_down = True
            else:
                self._resources_shut_down = True
                self._stop_event.set()
                self._clip_enabled_ev.set()
                self._ui_queue.put(None)
                while True:
                    try:
                        self._notif_queue.put_nowait(None)
                        break
                    except queue.Full:
                        try:
                            self._notif_queue.get_nowait()
                        except queue.Empty:
                            pass

        if not already_shut_down:
            try:
                if self._loopback is not None:
                    try:
                        self._loopback.stop()
                    except Exception:  # noqa: BLE001
                        pass
                    self._loopback = None

                shutdown_window_subsystems(self)
            finally:
                if release_mutex and not self._defer_mutex_release:
                    self._release_app_mutex()
        elif release_mutex and not self._defer_mutex_release:
            self._release_app_mutex()

    def shutdown_all_resources(self) -> None:
        self._shutdown_resources()

    def restart_app(self) -> bool:
        """Request a clean shutdown followed by a detached `subprocess.Popen` relaunch on Windows."""
        self._restart_requested = True
        self.close()
        return False


def spawn_windows_relaunch() -> subprocess.Popen[Any]:
    """Spawn a detached new AetherDL process on Windows (both frozen `.exe` and Python venv installs)."""
    env = os.environ.copy()
    if getattr(sys, "frozen", False):
        # Required by PyInstaller 6.9+ so the relaunched .exe initializes its own fresh _MEIPASS context
        env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
        cmd = [sys.executable]
    else:
        pkg_root = str(Path(__file__).resolve().parent.parent)
        cur_pypath = env.get("PYTHONPATH", "")
        parts = [p for p in cur_pypath.split(os.pathsep) if p]
        if pkg_root not in parts:
            env["PYTHONPATH"] = os.pathsep.join([pkg_root, *parts])
        cmd = [sys.executable, "-m", "aether_dl.main"]
    return subprocess.Popen(
        cmd,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        close_fds=True,
        creationflags=CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP,
    )


def run_windows_app(argv: list[str] | None = None) -> int:
    """Run AetherDL natively on Windows 10/11 with single-instance CLI forwarding & Edge WebView2."""
    eff_argv = list(argv if argv is not None else sys.argv)
    if try_handoff_to_running_instance(eff_argv):
        return 0

    mutex_handle, already_exists = acquire_windows_app_mutex_ex()
    if already_exists:
        # A sibling instance owns the named mutex and may still be finishing cold-boot PyInstaller + loopback startup:
        # poll up to 10s for handoff before exiting cleanly so rapid double-clicks never launch two instances.
        handoff_deadline = time.monotonic() + 10.0
        while time.monotonic() < handoff_deadline:
            if try_handoff_to_running_instance(eff_argv):
                break
            time.sleep(0.08)
        release_windows_app_mutex(mutex_handle)
        return 0

    if webview is None:
        release_windows_app_mutex(mutex_handle)
        raise RuntimeError(
            "pywebview is not installed. Run `pip install -r requirements-windows.txt`."
        )

    set_windows_app_user_model_id(APP_ID)
    _ensure_win_aumid_registered(APP_ID, APP_NAME)
    win: WinAetherWindow | None = None
    loopback: _LocalHostBridgeServer | None = None
    try:
        win = WinAetherWindow()
        win._defer_mutex_release = True
        win._app_mutex_handle = mutex_handle or acquire_windows_app_mutex()
        mutex_handle = 0  # Ownership transferred to win; released in finally after webview + subsystems + relays stop

        def _handle_ipc_handoff(args: list[str]) -> None:
            win.focus_window()
            if args:
                process_cli_arguments(win, args)

        loopback = _LocalHostBridgeServer(on_handoff=_handle_ipc_handoff)
        loopback.start()
        win._loopback = loopback

        win.create_webview_window(url=loopback.ui_url)
        cli_args = eff_argv[1:]
        if cli_args:
            threading.Thread(
                target=process_cli_arguments,
                args=(win, cli_args),
                name="aether-win-cli-args",
                daemon=True,
            ).start()

        start_kwargs: dict[str, Any] = {"gui": "edgechromium", "debug": False}
        icon_path = resolve_app_icon_path()
        if icon_path is not None:
            start_kwargs["icon"] = str(icon_path)
        try:
            webview.start(**start_kwargs)
        except TypeError:
            # Older pywebview versions may not accept `icon=` keyword in `webview.start`
            start_kwargs.pop("icon", None)
            webview.start(**start_kwargs)
    finally:
        try:
            if win is not None:
                win._shutdown_resources(release_mutex=False)
            elif loopback is not None:
                try:
                    loopback.stop()
                except Exception:  # noqa: BLE001
                    pass
            try:
                from .proxy_manager import _shutdown_global_relays

                _shutdown_global_relays()
            except Exception:  # noqa: BLE001
                pass
        finally:
            if win is not None:
                win._defer_mutex_release = False
                win._release_app_mutex()
            if mutex_handle:
                release_windows_app_mutex(mutex_handle)
                mutex_handle = 0

    if win is not None and win._restart_requested:
        spawn_windows_relaunch()
    return 0
