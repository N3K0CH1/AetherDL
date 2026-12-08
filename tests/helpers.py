# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Shared test infrastructure: programmable local HTTP servers, real archive fixtures, and managed lifecycles."""

from __future__ import annotations

import contextlib
import http.server
import io
import json
import socketserver
import struct
import tempfile
import threading
import time
import zipfile
from pathlib import Path
from typing import Any, Callable

from aether_dl.bridge import Bridge
from aether_dl.database import Database
from aether_dl.downloader import DownloadManager
from aether_dl.models import AppSettings


class StubWindow:
    """Reusable headless desktop window stub recording evaluated JS, Bridge RPC replies, and emitted UI events."""

    def __init__(self, settings: AppSettings | None = None) -> None:
        self.settings = settings
        self.evals: list[str] = []
        self.replies: list[tuple[str, bool, Any, Any]] = []
        self.events: list[tuple[str, Any]] = []
        self.notifications: list[tuple[str, str]] = []
        self._is_maximized = False
        self._is_fullscreen = False
        self._is_tiled = False
        self._view_lock = threading.Lock()
        self._pending_view = ""
        self._pending_toasts: list[dict[str, Any]] = []
        self._ui_initialized = True

    def run_on_main_thread(self, fn: Callable[[], Any]) -> None:
        fn()

    def eval_js(self, script: str) -> bool:
        self.evals.append(script)
        resp_prefix = "window.AetherBridge && window.AetherBridge.onResponse("
        ev_prefix = "window.AetherBridge && window.AetherBridge.onEvent("
        if script.startswith(resp_prefix) and script.endswith(");"):
            req_id, ok, data, error = json.loads("[" + script[len(resp_prefix) : -2] + "]")
            self.replies.append((str(req_id), bool(ok), data, error))
        elif script.startswith(ev_prefix) and script.endswith(");"):
            ev_name, payload = json.loads("[" + script[len(ev_prefix) : -2] + "]")
            self.events.append((str(ev_name), payload))
        return False

    def send_notification(self, title: str, body: str, *_args: object, **_kwargs: object) -> None:
        self.notifications.append((str(title), str(body)))

    def set_theme_bg(self, _theme: str) -> bool:
        return False

    def set_clipboard_monitor(self, _enabled: bool) -> None:
        pass


@contextlib.contextmanager
def managed_bridge(
    *,
    tmp_dir: str | Path | None = None,
    settings_overrides: dict[str, Any] | None = None,
) -> Any:
    """Yield `(tmp_root, db, settings, mgr, win, bridge)` and guarantee clean shutdown of all resources."""
    with managed_download_manager(tmp_dir=tmp_dir, settings_overrides=settings_overrides) as (
        tmp_root,
        db,
        settings,
        mgr,
    ):
        win = StubWindow(settings=settings)
        bridge = Bridge(win, db, mgr, settings)  # type: ignore[arg-type]
        try:
            yield tmp_root, db, settings, mgr, win, bridge
        finally:
            bridge.shutdown()


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


@contextlib.contextmanager
def local_http_server(
    handler_cls: type[http.server.BaseHTTPRequestHandler],
) -> Any:
    """Start a threaded loopback HTTP server on an ephemeral port and always shut it down cleanly."""
    srv = ThreadedHTTPServer(("127.0.0.1", 0), handler_cls)
    port = int(srv.server_address[1])
    t = threading.Thread(target=srv.serve_forever, name=f"test-http-{port}", daemon=True)
    t.start()
    try:
        yield srv, port, f"http://127.0.0.1:{port}"
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2.0)


@contextlib.contextmanager
def managed_download_manager(
    *,
    tmp_dir: str | Path | None = None,
    settings_overrides: dict[str, Any] | None = None,
    on_toast: Callable[[str, str, str], None] | None = None,
    on_password_detected: Callable[[dict[str, Any]], None] | None = None,
) -> Any:
    """Yield (tmp_path, db, settings, mgr) and guarantee clean shutdown + SQLite close."""
    with contextlib.ExitStack() as stack:
        if tmp_dir is None:
            tmp_root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        else:
            tmp_root = Path(tmp_dir)
            tmp_root.mkdir(parents=True, exist_ok=True)
        db = Database(tmp_root / "test.db")
        cfg_kwargs: dict[str, Any] = {
            "download_dir": str(tmp_root),
            "notifications": False,
            "auto_extract": False,
        }
        if settings_overrides:
            cfg_kwargs.update(settings_overrides)
        settings = AppSettings(**cfg_kwargs)
        db.save_settings(settings)
        mgr = DownloadManager(
            db,
            settings,
            on_toast=on_toast,
            on_password_detected=on_password_detected,
        )
        try:
            yield tmp_root, db, settings, mgr
        finally:
            mgr.shutdown()
            db.close()


def wait_for_status(
    mgr: DownloadManager,
    download_id: str,
    target_statuses: tuple[str, ...],
    *,
    timeout: float = 12.0,
) -> dict[str, Any]:
    """Poll DownloadManager snapshot until `download_id` reaches one of `target_statuses`."""
    deadline = time.monotonic() + timeout
    last_snap: dict[str, Any] | None = None
    while time.monotonic() < deadline:
        snaps = mgr.get_snapshot().get("downloads") or []
        for s in snaps:
            if s.get("id") == download_id:
                last_snap = s
                if s.get("status") in target_statuses:
                    return s
                break
        time.sleep(0.03)
    raise AssertionError(
        f"Download {download_id} did not reach {target_statuses} within {timeout}s; last={last_snap}"
    )


def build_zip_bytes(entries: dict[str, bytes], compress_type: int = zipfile.ZIP_STORED) -> bytes:
    """Build a valid unencrypted ZIP archive in memory."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=compress_type) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def build_unencrypted_zip_with_nested_encrypted_lfh_signature() -> bytes:
    """Build a real unencrypted ZIP whose >16KiB first entry contains a fake encrypted PK\\x03\\x04 header.

    Simulates storing an inner encrypted .zip/.docx/.jar/.apk inside an unencrypted outer .zip.
    """
    fake_inner_lfh = struct.pack(
        "<IHHHHHIIIHH",
        0x04034B50,  # PK\x03\x04
        20,          # version needed
        0x0001,      # general purpose bit 0 (encrypted!)
        0,           # method stored
        0, 0,        # time/date
        0, 10, 10,   # crc, comp_sz, uncomp_sz
        9, 0,        # fn_len, ex_len
    ) + b"inner.txt" + b"0123456789"
    # Place the fake encrypted LFH within the first 8192 bytes of a 20 KiB stored entry
    outer_payload = (b"A" * 200) + fake_inner_lfh + (b"B" * 20000)
    return build_zip_bytes({"nested_container.bin": outer_payload, "readme.txt": b"plain ok"})


def build_zipcrypto_encrypted_zip(filename: str, plaintext: bytes, password: str) -> bytes:
    """Build a standard ZipCrypto (traditional PKWARE) encrypted ZIP verifiable by stdlib zipfile & 7z."""
    import zlib

    crc = zlib.crc32(plaintext) & 0xFFFFFFFF

    # ZipCrypto key state
    k0, k1, k2 = 0x12345678, 0x23456789, 0x34567890
    crc_table: list[int] = []
    for n in range(256):
        c = n
        for _ in range(8):
            c = (c >> 1) ^ 0xEDB88320 if (c & 1) else (c >> 1)
        crc_table.append(c)

    def _crc32_byte(old_crc: int, ch: int) -> int:
        return ((old_crc >> 8) ^ crc_table[(old_crc ^ ch) & 0xFF]) & 0xFFFFFFFF

    def _update_keys(ch: int) -> None:
        nonlocal k0, k1, k2
        k0 = _crc32_byte(k0, ch)
        k1 = ((k1 + (k0 & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        k2 = _crc32_byte(k2, (k1 >> 24) & 0xFF)

    def _decrypt_byte() -> int:
        tmp = (k2 | 2) & 0xFFFF
        return ((tmp * (tmp ^ 1)) >> 8) & 0xFF

    for b in password.encode("utf-8"):
        _update_keys(b)

    enc_header_plain = bytes([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, (crc >> 24) & 0xFF])
    enc_out = bytearray()
    for ch in enc_header_plain + plaintext:
        c = ch ^ _decrypt_byte()
        _update_keys(ch)
        enc_out.append(c)

    fname_b = filename.encode("utf-8")
    comp_data = bytes(enc_out)
    lfh = struct.pack(
        "<IHHHHHIIIHH",
        0x04034B50,
        20,
        0x0001,  # encrypted bit
        0,       # stored
        0, 0,
        crc,
        len(comp_data),
        len(plaintext),
        len(fname_b),
        0,
    ) + fname_b
    cd_offset = len(lfh) + len(comp_data)
    cd = struct.pack(
        "<IHHHHHHIIIHHHHHII",
        0x02014B50,
        20, 20,
        0x0001,
        0,
        0, 0,
        crc,
        len(comp_data),
        len(plaintext),
        len(fname_b),
        0, 0, 0, 0, 0,
        0,
    ) + fname_b
    eocd = struct.pack(
        "<IHHHHIIH",
        0x06054B50,
        0, 0,
        1, 1,
        len(cd),
        cd_offset,
        0,
    )
    return lfh + comp_data + cd + eocd
