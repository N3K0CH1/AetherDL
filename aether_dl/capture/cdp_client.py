# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Minimal stdlib RFC 6455 Chrome DevTools Protocol WebSocket client and browser process helpers."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import socket
import struct
import sys
import threading
import time
import weakref
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from ..fs_io import _kill_process_tree, _resolve_facade_attr, _safe_rmtree, _signal_process_group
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
        clean_url = validate_cdp_ws_url(ws_url, expected_port=expected_port)
        parsed = urlparse(clean_url)
        raw_host = (parsed.hostname or "").strip("[]").lower()
        connect_host = "::1" if raw_host == "::1" else "127.0.0.1"
        host_hdr = f"[::1]:{parsed.port}" if connect_host == "::1" else f"{connect_host}:{parsed.port}"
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
            f"Host: {host_hdr}\r\n"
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
            clear_cdp_isolated_world_cache(self)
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
                    if not isinstance(data, dict):
                        continue
                    if "id" in data:
                        raw_id = data["id"]
                        if isinstance(raw_id, bool):
                            continue
                        try:
                            cid = int(raw_id)
                        except (TypeError, ValueError):
                            continue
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
            clear_cdp_isolated_world_cache(self)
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
    """Read Chromium's `DevToolsActivePort` inside the `0700` profile directory if present (refusing symlinks)."""
    p = profile_dir / "DevToolsActivePort"
    try:
        if p.is_symlink() or not p.is_file():
            return None
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        fd = os.open(str(p), flags)
        with os.fdopen(fd, "rb") as fp:
            raw = fp.read(4096).decode("utf-8", errors="ignore")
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
    ws_path = ""
    if len(lines) >= 2 and lines[1].startswith("/"):
        cand = lines[1]
        if not any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F or ch == "#" for ch in cand):
            ws_path = cand
    return (port, ws_path)


def wait_devtools_active_port(
    profile_dir: Path,
    cdp_port: int,
    *,
    require_present: bool = False,
    timeout: float = 1.0,
    abort_check: Any = None,
) -> str:
    """Read (and optionally wait briefly for) `DevToolsActivePort`, verifying port match and returning ws_path."""
    deadline = time.monotonic() + max(0.0, float(timeout or 0.0))
    found = False
    last_path = ""
    while True:
        dt_info = read_devtools_active_port(profile_dir)
        if dt_info is not None:
            dt_port, dt_path = dt_info
            if dt_port != cdp_port:
                raise RuntimeError(f"CDP port collision detected ({dt_port} != {cdp_port})")
            found = True
            last_path = dt_path
            if dt_path or not require_present:
                return dt_path
        if not require_present or time.monotonic() >= deadline:
            break
        if callable(abort_check) and abort_check():
            break
        time.sleep(0.05)
    if require_present and not found:
        raise RuntimeError("Chromium DevToolsActivePort missing after startup; refusing unverified CDP endpoint")
    return last_path


def validate_cdp_ws_url(
    ws_url: str,
    *,
    expected_port: int | None = None,
    expected_path: str = "",
) -> str:
    """Verify a CDP debugger URL uses `ws://` on loopback without whitespace, control chars, userinfo, or fragments."""
    raw = str(ws_url or "")
    if not raw or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError(f"Invalid CDP WebSocket URL: {raw!r}")
    if "#" in raw:
        raise ValueError(f"Refusing CDP WebSocket URL with fragment: {raw}")
    parsed = urlparse(raw)
    if (parsed.scheme or "").lower() != "ws":
        raise ValueError(f"Refusing non-ws CDP WebSocket URL: {raw}")
    if parsed.username is not None or parsed.password is not None or "@" in (parsed.netloc or ""):
        raise ValueError(f"Refusing CDP WebSocket URL with userinfo: {raw}")
    if parsed.fragment:
        raise ValueError(f"Refusing CDP WebSocket URL with fragment: {raw}")
    raw_host = (parsed.hostname or "").strip("[]").lower()
    if raw_host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError(f"Refusing non-loopback CDP WebSocket host: {raw_host}")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid CDP WebSocket port: {raw}") from exc
    if not port:
        raise ValueError(f"Missing CDP WebSocket port: {raw}")
    if expected_port is not None and int(port) != int(expected_port):
        raise ValueError(f"CDP WebSocket port mismatch: {port} != {expected_port}")
    if expected_path and (parsed.path or "") != expected_path:
        raise ValueError(f"CDP WebSocket path mismatch: {parsed.path!r} != {expected_path!r}")
    return raw


_ISOLATED_WORLD_LOCK = threading.Lock()
_ISOLATED_WORLD_CACHE: weakref.WeakKeyDictionary[Any, dict[tuple[str, str], int]] = weakref.WeakKeyDictionary()


def clear_cdp_isolated_world_cache(ws: Any, session_id: str | None = None) -> None:
    """Evict cached CDP isolated-world `executionContextId`(s) for a WebSocket (all or one session)."""
    if ws is None:
        return
    with _ISOLATED_WORLD_LOCK:
        try:
            sess_map = _ISOLATED_WORLD_CACHE.get(ws)
        except TypeError:
            return
        if not sess_map:
            return
        if session_id is None:
            _ISOLATED_WORLD_CACHE.pop(ws, None)
        else:
            sid_s = str(session_id)
            for k in [k for k in sess_map if k[0] == sid_s]:
                sess_map.pop(k, None)


def _create_cdp_isolated_world(ws: Any, session_id: str, world_name: str, timeout: float) -> int:
    ft = ws.call("Page.getFrameTree", {}, timeout=min(timeout, 1.5), session_id=session_id)
    frame_id = str((((ft or {}).get("frameTree") or {}).get("frame") or {}).get("id") or "")
    if not frame_id:
        raise RuntimeError("CDP Page.getFrameTree did not return a main frameId")
    iw = ws.call(
        "Page.createIsolatedWorld",
        {"frameId": frame_id, "worldName": world_name, "grantUniveralAccess": False},
        timeout=min(timeout, 1.5),
        session_id=session_id,
    )
    ctx_id = (iw or {}).get("executionContextId") if isinstance(iw, dict) else None
    if not isinstance(ctx_id, int) or isinstance(ctx_id, bool) or ctx_id <= 0:
        raise RuntimeError("CDP Page.createIsolatedWorld did not return a valid executionContextId")
    return ctx_id


def _is_stale_context_error(exc: BaseException) -> bool:
    low = str(exc or "").lower()
    if any(tok in low for tok in ("socket closed", "disconnected", "timed out")):
        return False
    return any(
        tok in low
        for tok in ("cannot find context", "execution context", "context with specified id", "unique context id", "navigated", "-32000")
    )


def cdp_eval_isolated(
    ws: Any,
    session_id: str,
    expression: str,
    *,
    world_name: str = "aether_capture_probe",
    timeout: float = 2.0,
    return_by_value: bool = True,
) -> dict[str, Any]:
    """Evaluate JS in a cached CDP isolated world (preventing page tampering, Main World fallback, & V8 world leaks)."""
    cache_key = (str(session_id or ""), str(world_name or "aether_capture_probe"))
    ctx_id: int | None = None
    with _ISOLATED_WORLD_LOCK:
        try:
            sess_map = _ISOLATED_WORLD_CACHE.get(ws)
            if sess_map is not None:
                ctx_id = sess_map.get(cache_key)
        except TypeError:
            pass

    from_cache = ctx_id is not None
    if ctx_id is None:
        try:
            ctx_id = _create_cdp_isolated_world(ws, session_id, world_name, timeout)
        except Exception as exc:
            raise RuntimeError(f"Failed creating CDP isolated world: {exc}") from exc
        with _ISOLATED_WORLD_LOCK:
            try:
                _ISOLATED_WORLD_CACHE.setdefault(ws, {})[cache_key] = ctx_id
            except TypeError:
                pass

    eval_params: dict[str, Any] = {
        "expression": expression,
        "returnByValue": return_by_value,
        "contextId": ctx_id,
    }
    try:
        return ws.call("Runtime.evaluate", eval_params, timeout=timeout, session_id=session_id)
    except Exception as exc:
        low_err = str(exc or "").lower()
        if "socket closed" in low_err or "disconnected" in low_err:
            clear_cdp_isolated_world_cache(ws)
            raise
        if not from_cache or not _is_stale_context_error(exc):
            raise
        with _ISOLATED_WORLD_LOCK:
            try:
                m = _ISOLATED_WORLD_CACHE.get(ws)
                if m is not None and m.get(cache_key) == ctx_id:
                    m.pop(cache_key, None)
            except TypeError:
                pass
        try:
            fresh_ctx = _create_cdp_isolated_world(ws, session_id, world_name, timeout)
        except Exception as exc2:
            raise RuntimeError(f"Failed refreshing CDP isolated world: {exc2}") from exc2
        with _ISOLATED_WORLD_LOCK:
            try:
                _ISOLATED_WORLD_CACHE.setdefault(ws, {})[cache_key] = fresh_ctx
            except TypeError:
                pass
        eval_params["contextId"] = fresh_ctx
        return ws.call("Runtime.evaluate", eval_params, timeout=timeout, session_id=session_id)


def cdp_notify_isolated(
    ws: Any,
    session_id: str,
    expression: str,
    *,
    world_name: str = "aether_capture_probe",
    timeout: float = 1.5,
) -> None:
    """Fire-and-forget isolated-world JS evaluation without blocking `_CdpWebSocket._read_loop`."""
    if ws is None or getattr(ws, "_closed", True) or not session_id:
        return
    if not callable(getattr(ws, "call", None)):
        send_fn = getattr(ws, "send", None)
        if callable(send_fn):
            try:
                send_fn("Runtime.evaluate", {"expression": expression, "returnByValue": False}, session_id=session_id)
            except Exception:
                pass
        return

    def _run() -> None:
        try:
            cdp_eval_isolated(ws, session_id, expression, world_name=world_name, timeout=timeout, return_by_value=False)
        except Exception:
            pass

    if threading.current_thread() is getattr(ws, "_reader", None):
        threading.Thread(target=_run, name="aether-cdp-iso-notify", daemon=True).start()
    else:
        _run()


def resolve_safe_staging_path(file_path_str: Any, *allowed_roots: Path | None) -> Path | None:
    """Resolve a download staging path only if it is not a symlink and stays strictly inside an allowed staging dir."""
    raw = str(file_path_str or "").strip()
    if not raw:
        return None
    try:
        cand = Path(raw)
        if cand.is_symlink():
            return None
        resolved = cand.resolve()
    except OSError:
        return None
    for root in allowed_roots:
        if root is None:
            continue
        try:
            root_res = Path(root).resolve()
            if resolved != root_res and resolved.is_relative_to(root_res):
                return resolved
        except OSError:
            continue
    return None


def unlink_safe_staging_file(part_path: Any, *allowed_roots: Path | None) -> None:
    """Unlink a staging file (and `.crdownload` sibling) only when strictly contained within an allowed staging dir."""
    if not part_path:
        return
    for cand in (Path(part_path), Path(f"{part_path}.crdownload")):
        safe_p = resolve_safe_staging_path(cand, *allowed_roots)
        if safe_p is not None and safe_p.exists():
            try:
                safe_p.unlink()
            except OSError:
                pass


def collect_chromium_capture_roots(base_root: Path, active_root: Path | None = None) -> list[Path]:
    """Return the default capture root plus any active or existing Linux Snap/fallback capture roots."""
    roots: list[Path] = [base_root]
    if active_root is not None and active_root not in roots:
        roots.append(active_root)
    if sys.platform.startswith("linux"):
        try:
            home = Path.home()
            snap_dir = home / "snap"
            if snap_dir.is_dir():
                for cand in sorted(snap_dir.glob("*/common/aether-dl/chromium-capture")):
                    if cand.is_dir() and not cand.is_symlink() and cand not in roots:
                        roots.append(cand)
            fallback = home / "AetherDL-capture"
            if fallback.is_dir() and not fallback.is_symlink() and fallback not in roots:
                roots.append(fallback)
        except OSError:
            pass
    return roots


def offscreen_window_xy() -> tuple[int, int]:
    """Return offscreen window `(x, y)` coordinates safely beyond all monitors (Windows multi-monitor aware)."""
    if sys.platform == "win32":
        try:
            import ctypes

            u32 = ctypes.windll.user32
            return int(u32.GetSystemMetrics(76)) - 1800, int(u32.GetSystemMetrics(77)) - 1800
        except Exception:
            pass
    return -2400, -2400


def resolve_chromium_capture_root(base_root: Path, browser_spec: dict[str, Any] | None = None) -> Path:
    """Resolve a writable capture root (handling Linux Snap confinement fallback with `0700` permissions)."""
    spec = browser_spec or {}
    cmd = list(spec.get("command") or [])
    raw = str(spec.get("path") or (cmd[0] if cmd else "") or "")
    if raw and sys.platform.startswith("linux"):
        cands = [raw]
        try:
            cands.append(os.path.realpath(raw))
        except OSError:
            pass
        snap_name = ""
        for c in cands:
            m = re.match(r"^/snap/([^/]+)/", c)
            if m and m.group(1) != "bin":
                snap_name = m.group(1)
                break
            if c.startswith("/snap/bin/"):
                snap_name = Path(c).name.split(".", 1)[0]
                break
        if snap_name:
            snap_root = Path.home() / "snap" / snap_name / "common" / "aether-dl" / "chromium-capture"
            try:
                snap_root.mkdir(parents=True, exist_ok=True)
                snap_root.chmod(0o700)
                if os.access(snap_root, os.W_OK):
                    (snap_root / "staging").mkdir(parents=True, exist_ok=True)
                    (snap_root / "staging").chmod(0o700)
                    return snap_root
            except OSError:
                pass
            fallback = Path.home() / "AetherDL-capture"
            for d in (fallback, fallback / "staging"):
                d.mkdir(parents=True, exist_ok=True)
                try:
                    d.chmod(0o700)
                except OSError:
                    pass
            return fallback
    return base_root


def build_chromium_launch_args(
    launch_profile: Path,
    cdp_port: int,
    proxy_server_arg: str = "",
    *,
    hidden: bool = False,
    headless: bool = False,
    offscreen_xy: tuple[int, int] | None = None,
    extra_args: list[str] | None = None,
) -> list[str]:
    """Build hardened Chromium/Edge CLI launch flags for CDP capture."""
    proxy_args: list[str] = []
    if proxy_server_arg:
        proxy_args = [
            f"--proxy-server={proxy_server_arg}",
            "--proxy-bypass-list=localhost;127.0.0.1;[::1]",
        ]
    if headless:
        mode_args = ["--headless=new", "about:blank"]
    else:
        ox, oy = offscreen_xy if offscreen_xy is not None else offscreen_window_xy()
        pos_args = [f"--window-position={ox},{oy}"] if hidden else []
        mode_args = [*pos_args, "--app=about:blank"]
    return [
        f"--user-data-dir={launch_profile}",
        f"--remote-debugging-port={cdp_port}",
        "--remote-debugging-address=127.0.0.1",
        "--no-first-run",
        "--no-default-browser-check",
        "--no-service-autorun",
        "--password-store=basic",
        "--hide-crash-restore-bubble",
        "--disable-session-crashed-bubble",
        "--disable-background-timer-throttling",
        "--disable-backgrounding-occluded-windows",
        "--disable-renderer-backgrounding",
        "--disable-features=CalculateNativeWinOcclusion,IntensiveWakeUpThrottling,Translate,msEdgeSidebarV2,msEdgeWelcomePage,msImplicitSignin",
        "--window-size=1040,760",
        *proxy_args,
        *(extra_args or []),
        *mode_args,
    ]


def is_chromium_profile_live(profile_dir: Path) -> bool:
    """Return True if a live Chromium process currently holds the singleton lock for `profile_dir`."""
    if os.name == "nt" or sys.platform == "win32":
        win_lock = profile_dir / "lockfile"
        if win_lock.exists():
            try:
                win_lock.unlink()
                return False
            except OSError:
                return True
        return False
    lock_path = profile_dir / "SingletonLock"
    if lock_path.is_symlink():
        try:
            target = os.readlink(lock_path)
            pid_str = target.rsplit("-", 1)[-1]
            if pid_str.isdigit():
                os.kill(int(pid_str), 0)
                return True
        except (OSError, ValueError):
            return False
    return False


def normalize_profile_exit_state(profile_dir: Path) -> None:
    """Mark the last profile exit clean so Chromium never shows the 'Restore pages?' crash bubble."""
    for prefs_path in (profile_dir / "Default" / "Preferences",):
        try:
            if not prefs_path.is_file():
                continue
            data = json.loads(prefs_path.read_text(encoding="utf-8"))
            prof = data.get("profile") if isinstance(data, dict) else None
            if not isinstance(prof, dict):
                continue
            changed = False
            if "exit_type" in prof and prof.get("exit_type") != "Normal":
                prof["exit_type"] = "Normal"
                changed = True
            if "exited_cleanly" in prof and prof.get("exited_cleanly") is not True:
                prof["exited_cleanly"] = True
                changed = True
            if changed:
                tmp_path = prefs_path.with_name(prefs_path.name + ".aether-tmp")
                tmp_path.write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
                os.replace(tmp_path, prefs_path)
        except Exception:
            pass


def prune_stale_staging_dir(staging_dir: Path, active_names: set[str], live_ephemeral: Path | None) -> None:
    """Delete orphaned staging files (> 1h old) and dead ephemeral `profile-session-*` dirs."""
    try:
        cutoff = time.time() - 3600.0
        for p in staging_dir.iterdir():
            if not p.is_file():
                continue
            base_n = p.name[:-11] if p.name.endswith(".crdownload") else p.name
            if p.name in active_names or base_n in active_names:
                continue
            try:
                if p.stat().st_mtime < cutoff:
                    p.unlink(missing_ok=True)
            except OSError:
                pass
        root = staging_dir.parent
        for ep in root.glob("profile-session-*"):
            if not ep.is_dir() or (live_ephemeral is not None and ep == live_ephemeral):
                continue
            if not is_chromium_profile_live(ep):
                _safe_rmtree(ep)
    except OSError:
        pass


def dispatch_cdp_trusted_click(ws: Any, session_id: str, x: int, y: int) -> None:
    """Dispatch a trusted CDP mouse click, falling back to isolated-world `.click()` on RPC failure."""
    if ws is None or getattr(ws, "_closed", True) or not session_id:
        return
    try:
        ws.call("Input.dispatchMouseEvent", {"type": "mouseMoved", "x": x, "y": y, "button": "none", "buttons": 0}, timeout=1.5, session_id=session_id)
        ws.call("Input.dispatchMouseEvent", {"type": "mousePressed", "x": x, "y": y, "button": "left", "buttons": 1, "clickCount": 1}, timeout=1.5, session_id=session_id)
        ws.call("Input.dispatchMouseEvent", {"type": "mouseReleased", "x": x, "y": y, "button": "left", "buttons": 0, "clickCount": 1}, timeout=1.5, session_id=session_id)
    except Exception:
        try:
            cdp_eval_isolated(
                ws,
                session_id,
                "(() => { const el = window.__aetherLastClickedEl; if (el && typeof el.click === 'function') { el.click(); return; } const n = document.querySelectorAll('[data-aether-clicked=\"1\"]'); if (n.length) n[n.length - 1].click(); })()",
                timeout=1.5,
                return_by_value=False,
            )
        except Exception:
            pass


def parse_cdp_cookies(raw_cookies: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Normalize CDP `Storage.getCookies` entries into AetherDL capture cookie dicts."""
    exported: list[dict[str, Any]] = []
    for c in raw_cookies:
        name = str(c.get("name") or "")
        if not name:
            continue
        exp_raw = float(c.get("expires") or 0)
        exported.append(
            {
                "domain": str(c.get("domain") or ""),
                "path": str(c.get("path") or "/"),
                "name": name,
                "value": str(c.get("value") or ""),
                "secure": bool(c.get("secure")),
                "http_only": bool(c.get("httpOnly")),
                "expires": int(exp_raw) if exp_raw > 0 else 0,
            }
        )
    return exported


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
    "build_chromium_launch_args",
    "cdp_eval_isolated",
    "cdp_notify_isolated",
    "clear_cdp_isolated_world_cache",
    "collect_chromium_capture_roots",
    "dispatch_cdp_trusted_click",
    "is_chromium_profile_live",
    "normalize_profile_exit_state",
    "offscreen_window_xy",
    "parse_cdp_cookies",
    "prune_stale_staging_dir",
    "read_devtools_active_port",
    "resolve_chromium_capture_root",
    "resolve_safe_staging_path",
    "unlink_safe_staging_file",
    "validate_cdp_ws_url",
    "wait_devtools_active_port",
]
