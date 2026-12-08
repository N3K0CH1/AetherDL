# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Shared cross-platform desktop window helpers, bounded file/CLI link importers, and capture routing."""

from __future__ import annotations

import base64
import sys
from typing import Any, Callable

from .proxy_manager import NoHealthyProxyError, redact_proxy_secrets

MAX_TORRENT_IMPORT_BYTES: int = 32 * 1024 * 1024  # 32 MiB
MAX_TEXT_IMPORT_BYTES: int = 16 * 1024 * 1024  # 16 MiB
MAX_TORRENT_B64_CHARS: int = ((MAX_TORRENT_IMPORT_BYTES + 2) // 3) * 4 + 4096

CLI_URL_PREFIXES: tuple[str, ...] = (
    "http://",
    "https://",
    "hxxp://",
    "hxxps://",
    "ftp://",
    "ftps://",
    "magnet:",
    "mega:",
    "ed2k://",
    "data:",
)

UNSUPPORTED_IMPORT_BINARY_EXTS: frozenset[str] = frozenset(
    {
        ".iso", ".img", ".dmg", ".vhd", ".vhdx", ".qcow2",
        ".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".tbz2", ".xz", ".txz", ".zst", ".lz4", ".cab", ".arj",
        ".mp4", ".mkv", ".webm", ".avi", ".mov", ".wmv", ".flv", ".m4v", ".ts", ".mts", ".m2ts", ".mpg", ".mpeg",
        ".mp3", ".flac", ".wav", ".m4a", ".ogg", ".opus", ".aac", ".wma", ".aiff",
        ".exe", ".msi", ".msix", ".deb", ".rpm", ".apk", ".aab", ".appimage", ".flatpak", ".snap", ".bin", ".run", ".pkg",
        ".dll", ".pyd", ".so", ".dylib", ".sys",
        ".pdf", ".epub", ".mobi", ".djvu", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp",
        ".sqlite", ".sqlite3", ".db", ".parquet", ".safetensors", ".gguf", ".onnx", ".pt", ".pth", ".whl", ".jar", ".war",
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".tif", ".tiff", ".ico", ".psd", ".ai", ".heic", ".avif",
    }
)


def decode_bounded_torrent_b64(
    b64_raw: str,
    *,
    b64decode_fn: Callable[[str], bytes] = base64.b64decode,
) -> bytes:
    """Validate and decode a base64 `.torrent` payload without allocating unbounded RAM."""
    payload = (b64_raw or "").strip()
    if "," in payload and payload.lower().startswith("data:"):
        payload = payload.split(",", 1)[1].strip()
    if not payload:
        raise ValueError("Empty torrent payload.")
    if len(payload) > MAX_TORRENT_B64_CHARS:
        raise ValueError("Torrent file exceeds 32 MB limit.")
    raw = b64decode_fn(payload)
    if len(raw) > MAX_TORRENT_IMPORT_BYTES:
        raise ValueError("Torrent file exceeds 32 MB limit.")
    return raw


def decode_imported_link_bytes(raw_bytes: bytes) -> str | None:
    """Decode UTF-8 / UTF-8-BOM / UTF-16LE / UTF-16BE / UTF-32 link lists while rejecting binary payloads."""
    if not raw_bytes:
        return ""
    if raw_bytes.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        decoded = raw_bytes.decode("utf-32", errors="replace")
        return None if "\x00" in decoded[:4096] else decoded
    if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
        decoded = raw_bytes.decode("utf-16", errors="replace")
        return None if "\x00" in decoded[:4096] else decoded
    if b"\x00" in raw_bytes[:8192]:
        return None
    return raw_bytes.decode("utf-8-sig", errors="replace")


def notify_torrent_staged_on_window(window: Any) -> None:
    """Emit or queue LinkGrabber navigation + toast when a `.torrent` file is opened via CLI/IPC."""
    toast_payload = {
        "type": "info",
        "title": "Torrent Opened",
        "message": "Staged .torrent file in LinkGrabber.",
    }
    emit_nav = False
    emit_toast = False
    vlock = getattr(window, "_view_lock", None)

    def _queue_or_mark() -> None:
        nonlocal emit_nav, emit_toast
        if not getattr(window, "_ui_initialized", False):
            if not getattr(window, "_pending_view", ""):
                window._pending_view = "grabber"
            if hasattr(window, "_pending_toasts"):
                window._pending_toasts.append(toast_payload)
        else:
            emit_nav = True
            emit_toast = True

    if vlock is not None:
        with vlock:
            _queue_or_mark()
    else:
        _queue_or_mark()

    if emit_nav:
        window.bridge.emit_event("navigate_view", {"view": "grabber"})
    if emit_toast:
        window.bridge.emit_event("toast", toast_payload)


def open_window_capture_session(
    window: Any,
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
    """Select/validate capture proxy routing and open `window.capture_manager` on Linux or Windows."""
    eff_route = route_spec
    eff_ep = chromium_proxy_endpoint
    pm = getattr(window.bridge, "_proxy_mgr", None)
    try:
        if eff_route is None and hasattr(window.bridge, "_select_capture_route"):
            eff_route, eff_ep = window.bridge._select_capture_route(
                url,
                grabbed_id=grabbed_id,
                replace_dl_id=replace_download_id,
            )
        elif eff_route is not None and eff_ep is None and pm is not None:
            if not getattr(eff_route, "is_direct", True) and getattr(eff_route, "proxy_url", None):
                eff_ep = pm.ensure_chromium_proxy_endpoint(eff_route)
    except NoHealthyProxyError as exc:
        msg = (
            window.bridge._redact_bridge_error(str(exc))
            if hasattr(window.bridge, "_redact_bridge_error")
            else redact_proxy_secrets(str(exc))
        )
        if hasattr(window.bridge, "emit_event"):
            window.bridge.emit_event(
                "toast",
                {
                    "type": "warning",
                    "title": "Capture Proxy Unavailable",
                    "message": msg,
                },
            )
        return
    window.capture_manager.open_url(
        url,
        save_dir=save_dir or window.settings.download_dir,
        grabbed_id=grabbed_id,
        replace_download_id=replace_download_id,
        hidden_first=hidden_first,
        unwrap_mode=unwrap_mode,
        skip_preintercept=skip_preintercept,
        route_spec=eff_route,
        proxy_manager=pm,
        chromium_proxy_endpoint=eff_ep,
    )


def shutdown_window_subsystems(window: Any) -> None:
    """Tear down `bridge`, `capture_manager`, `downloader`, and `db` with isolated exception boundaries."""

    def _capture_teardown() -> None:
        cm = window.capture_manager
        fn: Callable[[], Any] | None = getattr(cm, "shutdown", None)
        if callable(fn):
            fn()
        else:
            cm.close_window(force=True)

    for step in (
        window.bridge.shutdown,
        _capture_teardown,
        window.downloader.shutdown,
        window.db.close,
    ):
        try:
            step()
        except Exception as exc:  # noqa: BLE001 - isolate each subsystem so none are skipped
            try:
                print(
                    f"AetherDL shutdown step failed: {redact_proxy_secrets(str(exc))}",
                    file=sys.stderr,
                )
            except Exception:  # noqa: BLE001
                pass
