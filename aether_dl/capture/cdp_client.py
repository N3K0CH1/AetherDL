# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Minimal stdlib RFC 6455 Chrome DevTools Protocol WebSocket client and browser process helpers."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import struct
import sys
import threading
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from ..fs_io import _kill_process_tree, _resolve_facade_attr, _signal_process_group
from ..platform_utils import data_home

_ORIG_DATA_HOME = data_home


def _wc_attr(attr_name: str, local_val: Any, orig_val: Any, source_module: Any = None) -> Any:
    return _resolve_facade_attr("aether_dl.web_capture", attr_name, local_val, orig_val, source_module)


class _CdpWebSocket:
    """Minimal stdlib RFC 6455 WebSocket client for Chrome DevTools Protocol."""

    _MAX_HANDSHAKE_BYTES = 65536
    _DEFAULT_MAX_FRAME_BYTES = 32 * 1024 * 1024

    def __init__(
        self,
        ws_url: str,
        on_event: Any = None,
        on_disconnect: Any = None,
        timeout: float = 5.0,
        *,
        expected_port: int | None = None,
        max_frame_bytes: int = _DEFAULT_MAX_FRAME_BYTES,
    ) -> None:
        parsed = urlparse(ws_url)
        if (parsed.scheme or "").lower() != "ws":
            raise ValueError(f"Refusing non-ws CDP WebSocket URL: {ws_url}")
        if not parsed.hostname or not parsed.port:
            raise ValueError(f"Invalid CDP WebSocket URL: {ws_url}")
        raw_host = parsed.hostname.strip("[]")
        if raw_host.lower() not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError(f"Refusing non-loopback CDP WebSocket host: {raw_host}")
        if expected_port is not None and int(parsed.port) != int(expected_port):
            raise ValueError(f"CDP WebSocket port mismatch: {parsed.port} != {expected_port}")
        connect_host = "127.0.0.1" if raw_host.lower() in ("localhost", "::1") else raw_host
        self._max_frame_bytes = max(65536, int(max_frame_bytes or self._DEFAULT_MAX_FRAME_BYTES))
        self._sock = socket.create_connection((connect_host, parsed.port), timeout=timeout)
        try:
            self._sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        self._sock.settimeout(timeout)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        expected_accept = base64.b64encode(
            hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
        ).decode("ascii")
        handshake = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {connect_host}:{parsed.port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
        try:
            self._sock.sendall(handshake)
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = self._sock.recv(4096)
                if not chunk:
                    raise ConnectionError("CDP WebSocket handshake closed early")
                buf += chunk
                if len(buf) > self._MAX_HANDSHAKE_BYTES:
                    raise ConnectionError("CDP WebSocket handshake response headers too large")
            hdr, rest = buf.split(b"\r\n\r\n", 1)
            hdr_lines = hdr.split(b"\r\n")
            status_line = hdr_lines[0]
            if b" 101 " not in status_line:
                raise ConnectionError(f"Unexpected CDP handshake response: {status_line.decode('utf-8', 'ignore')}")
            accept_val = ""
            for raw_ln in hdr_lines[1:]:
                if b":" in raw_ln:
                    k_b, v_b = raw_ln.split(b":", 1)
                    if k_b.strip().lower() == b"sec-websocket-accept":
                        accept_val = v_b.strip().decode("ascii", "ignore")
                        break
            if accept_val != expected_accept:
                raise ConnectionError("Invalid CDP WebSocket Sec-WebSocket-Accept header")
        except Exception:
            try:
                self._sock.close()
            except Exception:
                pass
            raise
        self._buf = rest
        self._sock.settimeout(None)
        self._on_event = on_event
        self._on_disconnect = on_disconnect
        self._write_lock = threading.Lock()
        self._pending_lock = threading.Lock()
        self._pending: dict[int, tuple[threading.Event, dict[str, Any]]] = {}
        self._next_id = 0
        self._closed = False
        self._reader = threading.Thread(target=self._read_loop, name="aether-cdp-ws", daemon=True)
        self._reader.start()

    def _read_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self._sock.recv(max(4096, n - len(self._buf)))
            if not chunk:
                raise EOFError("CDP WebSocket closed")
            self._buf += chunk
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        mask = os.urandom(4)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        hdr = bytearray([0x80 | (opcode & 0x0F)])
        n = len(payload)
        if n < 126:
            hdr.append(0x80 | n)
        elif n < 65536:
            hdr.append(0x80 | 126)
            hdr.extend(struct.pack("!H", n))
        else:
            hdr.append(0x80 | 127)
            hdr.extend(struct.pack("!Q", n))
        with self._write_lock:
            self._sock.sendall(bytes(hdr) + mask + masked)

    def send(self, method: str, params: dict[str, Any] | None = None, session_id: str | None = None) -> int:
        with self._pending_lock:
            if self._closed:
                raise RuntimeError("CDP socket closed")
            self._next_id += 1
            cid = self._next_id
        msg: dict[str, Any] = {"id": cid, "method": method, "params": params or {}}
        if session_id:
            msg["sessionId"] = session_id
        self._send_frame(0x1, json.dumps(msg).encode("utf-8"))
        return cid

    def call(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        timeout: float = 4.0,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        ev = threading.Event()
        holder: dict[str, Any] = {}
        with self._pending_lock:
            if self._closed:
                raise RuntimeError("CDP socket closed")
            self._next_id += 1
            cid = self._next_id
            self._pending[cid] = (ev, holder)
        msg: dict[str, Any] = {"id": cid, "method": method, "params": params or {}}
        if session_id:
            msg["sessionId"] = session_id
        try:
            self._send_frame(0x1, json.dumps(msg).encode("utf-8"))
        except Exception:
            with self._pending_lock:
                self._pending.pop(cid, None)
            raise
        if not ev.wait(timeout=timeout):
            with self._pending_lock:
                self._pending.pop(cid, None)
            raise TimeoutError(f"CDP call timed out: {method}")
        if "error" in holder:
            raise RuntimeError(str(holder["error"]))
        return dict(holder.get("result") or {})

    def _read_loop(self) -> None:
        fragments: list[bytes] = []
        frag_bytes = 0
        try:
            while not self._closed:
                b1, b2 = self._read_exact(2)
                fin = bool(b1 & 0x80)
                op = b1 & 0x0F
                masked = bool(b2 & 0x80)
                plen = b2 & 0x7F
                if plen == 126:
                    plen = struct.unpack("!H", self._read_exact(2))[0]
                elif plen == 127:
                    plen = struct.unpack("!Q", self._read_exact(8))[0]
                if plen > self._max_frame_bytes or (frag_bytes + plen) > self._max_frame_bytes:
                    raise ValueError(f"CDP WebSocket frame exceeds max size ({plen} bytes)")
                mkey = self._read_exact(4) if masked else b""
                payload = self._read_exact(plen)
                if masked:
                    payload = bytes(b ^ mkey[i % 4] for i, b in enumerate(payload))
                if op == 0x8:
                    break
                if op == 0x9:
                    try:
                        self._send_frame(0xA, payload)
                    except Exception:
                        break
                    continue
                if op == 0xA:
                    continue
                if op in (0x1, 0x0):
                    fragments.append(payload)
                    frag_bytes += len(payload)
                    if not fin:
                        continue
                    raw_text = b"".join(fragments).decode("utf-8", errors="replace")
                    fragments.clear()
                    frag_bytes = 0
                    try:
                        data = json.loads(raw_text)
                    except Exception:
                        continue
                    if "id" in data:
                        cid = int(data["id"])
                        with self._pending_lock:
                            entry = self._pending.pop(cid, None)
                        if entry is not None:
                            ev, holder = entry
                            if "error" in data:
                                holder["error"] = data["error"]
                            else:
                                holder["result"] = data.get("result") or {}
                            ev.set()
                    elif "method" in data and self._on_event is not None:
                        try:
                            raw_params = data.get("params")
                            ev_params = dict(raw_params) if isinstance(raw_params, dict) else {}
                            ev_sid = data.get("sessionId")
                            if ev_sid and "_sessionId" not in ev_params:
                                ev_params["_sessionId"] = str(ev_sid)
                            self._on_event(str(data["method"]), ev_params)
                        except Exception:
                            pass
        except Exception:
            pass
        finally:
            with self._pending_lock:
                self._closed = True
                for _cid, (ev, holder) in list(self._pending.items()):
                    holder["error"] = {"message": "CDP socket disconnected"}
                    ev.set()
                self._pending.clear()
            try:
                self._sock.close()
            except Exception:
                pass
            if self._on_disconnect is not None:
                try:
                    self._on_disconnect()
                except Exception:
                    pass

    def close(self) -> None:
        self._closed = True
        try:
            self._sock.shutdown(socket.SHUT_RDWR)
        except Exception:
            pass
        try:
            self._sock.close()
        except Exception:
            pass


def _chromium_capture_root() -> Path:
    data_home_fn = _wc_attr("data_home", data_home, _ORIG_DATA_HOME, "aether_dl.platform_utils")
    sub = "cdp-profile" if sys.platform == "win32" else "chromium-capture"
    root = data_home_fn() / "aether-dl" / sub
    prof = root / "profile"
    stage = root / "staging"
    is_win = os.name == "nt" or sys.platform == "win32"
    for d in (root, prof, stage):
        d.mkdir(parents=True, exist_ok=True)
        if not is_win:
            try:
                d.chmod(0o700)
            except OSError:
                pass
    return root


def _free_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def read_devtools_active_port(profile_dir: Path) -> tuple[int, str] | None:
    """Read Chromium's `DevToolsActivePort` inside the `0700` profile directory if present."""
    try:
        raw = (profile_dir / "DevToolsActivePort").read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None
    lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
    if not lines:
        return None
    try:
        port = int(lines[0])
    except ValueError:
        return None
    if port <= 0 or port > 65535:
        return None
    ws_path = lines[1] if len(lines) >= 2 and lines[1].startswith("/") else ""
    return (port, ws_path)


def validate_cdp_ws_url(
    ws_url: str,
    *,
    expected_port: int | None = None,
    expected_path: str = "",
) -> str:
    """Verify a CDP debugger URL uses `ws://` on loopback and matches the expected port/path."""
    clean = str(ws_url or "").strip()
    parsed = urlparse(clean)
    if (parsed.scheme or "").lower() != "ws":
        raise ValueError(f"Refusing non-ws CDP WebSocket URL: {clean}")
    raw_host = (parsed.hostname or "").strip("[]").lower()
    if raw_host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError(f"Refusing non-loopback CDP WebSocket host: {raw_host}")
    if not parsed.port:
        raise ValueError(f"Missing CDP WebSocket port: {clean}")
    if expected_port is not None and int(parsed.port) != int(expected_port):
        raise ValueError(f"CDP WebSocket port mismatch: {parsed.port} != {expected_port}")
    if expected_path and (parsed.path or "") != expected_path:
        raise ValueError(f"CDP WebSocket path mismatch: {parsed.path!r} != {expected_path!r}")
    return clean


def cdp_eval_isolated(
    ws: Any,
    session_id: str,
    expression: str,
    *,
    world_name: str = "aether_capture_probe",
    timeout: float = 2.0,
    return_by_value: bool = True,
) -> dict[str, Any]:
    """Evaluate JS in a CDP isolated world (preventing page `JSON.stringify`/prototype tampering)."""
    eval_params: dict[str, Any] = {"expression": expression, "returnByValue": return_by_value}
    try:
        ft = ws.call("Page.getFrameTree", {}, timeout=min(timeout, 1.5), session_id=session_id)
        frame_id = str((((ft or {}).get("frameTree") or {}).get("frame") or {}).get("id") or "")
        if frame_id:
            iw = ws.call(
                "Page.createIsolatedWorld",
                {"frameId": frame_id, "worldName": world_name, "grantUniveralAccess": False},
                timeout=min(timeout, 1.5),
                session_id=session_id,
            )
            ctx_id = (iw or {}).get("executionContextId") if isinstance(iw, dict) else None
            if isinstance(ctx_id, int) and ctx_id > 0:
                eval_params["contextId"] = ctx_id
    except Exception:
        pass
    return ws.call("Runtime.evaluate", eval_params, timeout=timeout, session_id=session_id)


def _terminate_process_tree(proc: Any, *, term_timeout: float = 2.0, kill_timeout: float = 1.0) -> None:
    """Terminate a capture browser launcher and every process in its process tree / session group."""
    _kill_process_tree(proc, term_timeout=term_timeout, kill_timeout=kill_timeout)


_INTERNAL_BROWSER_URL_PREFIXES = (
    "chrome://",
    "edge://",
    "devtools://",
    "chrome-extension://",
    "chrome-untrusted://",
    "brave://",
    "vivaldi://",
    "opera://",
)


def _is_internal_browser_url(url: str) -> bool:
    low = str(url or "").strip().lower()
    return bool(low and low.startswith(_INTERNAL_BROWSER_URL_PREFIXES))


__all__ = [
    "_CdpWebSocket",
    "_chromium_capture_root",
    "_free_local_port",
    "_is_internal_browser_url",
    "_signal_process_group",
    "_terminate_process_tree",
    "cdp_eval_isolated",
    "read_devtools_active_port",
    "validate_cdp_ws_url",
]
