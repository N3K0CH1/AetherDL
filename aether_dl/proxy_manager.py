# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Proxy pool management, per-route quota failover, Tor stream isolation, and Chromium SOCKS5 relay."""

from __future__ import annotations

import atexit
import ipaddress
import os
import re
import select
import socket
import socketserver
import struct
import threading
import time
import uuid
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, quote_plus, unquote, urlparse, urlsplit

import httpx

from .database import Database
from .models import AppSettings
from .net_utils import is_loopback_url, make_http_client, normalize_proxy_url
from .quotas import QuotaTracker, host_key_from_url, is_ip_scoped_quota_host

SUPPORTED_PROXY_SCHEMES = ("http", "https", "socks5", "socks5h")
SOCKS_DEFAULT_PORTS = (1080, 9050, 9150)
TOR_ISOLATE_PORTS = (9050, 9150)
QUARANTINE_BACKOFF_SECONDS = (120.0, 300.0, 900.0)

PROXY_PRESETS: dict[str, dict[str, Any]] = {
    "tor_local": {
        "label": "Local Tor (9050)",
        "scheme": "socks5h",
        "host": "127.0.0.1",
        "port": 9050,
        "username": "",
        "password": "",
        "tor_isolate": True,
        "priority": 10,
    },
    "socks5_local": {
        "label": "Local SOCKS5 (1080)",
        "scheme": "socks5h",
        "host": "127.0.0.1",
        "port": 1080,
        "username": "",
        "password": "",
        "tor_isolate": False,
        "priority": 5,
    },
    "mullvad_wg": {
        "label": "Mullvad WireGuard (1080)",
        "scheme": "socks5h",
        "host": "10.64.0.1",
        "port": 1080,
        "username": "",
        "password": "",
        "tor_isolate": False,
        "priority": 5,
    },
}

_URL_AUTH_RE = re.compile(r"\b((?:https?|socks5h?|socks4a?|ftp)://)([^/\s]+)@", re.IGNORECASE)
_BARE_AUTH_RE = re.compile(r"(?<![A-Za-z0-9._:/-])([^/\s:@]+:[^/\s]+)@(?=[A-Za-z0-9.\[-])")
_COLON_FOUR_TUPLE_RE = re.compile(
    r"\b((?:\d{1,3}\.){3}\d{1,3}|(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}):(\d{2,5}):([^\s:]+):([^\s]+)"
)
_INLINE_COMMENT_RE = re.compile(r"\s+#\s*(.+)$")


class NoHealthyProxyError(RuntimeError):
    """Raised when allow_direct_fallback=False and no healthy non-cooled-down proxy exists."""


def base_proxy_id(route_id: str) -> str:
    """Return base proxy ID from a route_id (stripping any '#<session_token>' suffix)."""
    raw = str(route_id or "direct").strip()
    if not raw or raw == "direct":
        return "direct"
    return raw.split("#", 1)[0]


def _format_host_for_url(host: str) -> str:
    h = str(host or "").strip()
    if ":" in h and not h.startswith("["):
        return f"[{h}]"
    return h


def _is_loopback_host(host: str) -> bool:
    h = str(host or "").strip().lower().strip("[]").rstrip(".")
    if not h:
        return False
    if h == "localhost" or h.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(h)
        if ip.is_loopback:
            return True
        mapped = getattr(ip, "ipv4_mapped", None)
        if mapped is not None and mapped.is_loopback:
            return True
    except ValueError:
        pass
    return False


def redact_proxy_secrets(text: str, extra_secrets: list[str] | None = None) -> str:
    """Strip embedded user:pass@ credentials and any known proxy passwords from text."""
    if not text:
        return ""
    out = str(text)
    out = _URL_AUTH_RE.sub(r"\1[REDACTED]@", out)
    out = _BARE_AUTH_RE.sub("[REDACTED]@", out)
    out = _COLON_FOUR_TUPLE_RE.sub(r"\1:\2:[REDACTED]", out)
    if extra_secrets:
        candidates: set[str] = set()
        for raw_sec in extra_secrets:
            sec = str(raw_sec or "")
            if not sec:
                continue
            candidates.add(sec)
            uq = unquote(sec)
            if uq:
                candidates.add(uq)
            q1 = quote(sec, safe="")
            if q1:
                candidates.add(q1)
            q2 = quote_plus(sec)
            if q2:
                candidates.add(q2)
        for token in sorted(candidates, key=len, reverse=True):
            out = out.replace(token, "[REDACTED]")
    return out


@dataclass
class RouteSpec:
    """Resolved network route for HTTP engines, resolvers, yt-dlp, and browser capture."""

    route_id: str
    label: str
    proxy_url: str | None = field(repr=False)
    redacted_url: str
    is_direct: bool
    scheme: str = ""
    host: str = ""
    port: int = 0
    username: str = field(default="", repr=False)
    password: str = field(default="", repr=False)

    @classmethod
    def direct(cls) -> "RouteSpec":
        return cls(
            route_id="direct",
            label="",
            proxy_url=None,
            redacted_url="direct",
            is_direct=True,
        )

    def to_ui_dict(self) -> dict[str, Any]:
        secrets = [self.password] if self.password else None
        return {
            "route_id": self.route_id,
            "label": redact_proxy_secrets(self.label, secrets),
            "redacted_url": redact_proxy_secrets(self.redacted_url, secrets),
            "is_direct": self.is_direct,
            "scheme": self.scheme,
            "host": self.host,
            "port": self.port,
        }


def _parse_host_port(hostport: str) -> tuple[str, int] | None:
    s = hostport.strip().rstrip("/")
    if not s:
        return None
    if s.startswith("["):
        m = re.match(r"^\[([^\]]+)\]:(\d+)$", s)
        if not m:
            return None
        host = m.group(1).strip()
        port_s = m.group(2)
    else:
        if ":" not in s:
            return None
        host, port_s = s.rsplit(":", 1)
        host = host.strip()
        if (
            ":" in host
            or not host
            or any(ch.isspace() or ord(ch) < 32 or ch in ("/", "\\", "?", "#") for ch in host)
        ):
            return None
    if not port_s.isdigit():
        return None
    port = int(port_s)
    if port < 1 or port > 65535:
        return None
    if ":" in host:
        try:
            ipaddress.ip_address(host)
        except ValueError:
            return None
    return host.lower(), port


def _default_proxy_label(scheme: str, host: str, port: int, tor_isolate: bool) -> str:
    if tor_isolate and _is_loopback_host(host):
        return f"Local Tor ({port})"
    disp_scheme = "SOCKS5" if scheme.lower().startswith("socks5") else scheme.upper()
    return f"{disp_scheme} {_format_host_for_url(host)}:{port}"


def parse_proxy_line(line: str) -> dict[str, Any] | None:
    """Parse a single proxy specification line into a normalized proxy dictionary, or None."""
    if not line:
        return None
    raw = str(line).strip()
    if not raw or raw.startswith("#") or raw.startswith("//"):
        return None

    custom_label = ""
    m_comment = _INLINE_COMMENT_RE.search(raw)
    if m_comment:
        custom_label = m_comment.group(1).strip()
        raw = raw[: m_comment.start()].strip()
    if not raw:
        return None

    scheme = ""
    host = ""
    port = 0
    username = ""
    password = ""

    if "://" in raw:
        scheme_part, rest = raw.split("://", 1)
        scheme = scheme_part.strip().lower()
        if scheme not in SUPPORTED_PROXY_SCHEMES:
            return None
        rest = rest.strip()
        if not rest:
            return None

        # Support non-standard provider export format: scheme://host:port:user:pass (never split '#' in pass!)
        if "@" not in rest and rest.startswith("["):
            m_v6_4 = re.match(r"^\[([^\]]+)\]:(\d+):([^:]*):(.*)$", rest)
            if m_v6_4:
                hp = _parse_host_port(f"[{m_v6_4.group(1)}]:{m_v6_4.group(2)}")
                if hp is None:
                    return None
                host, port = hp
                username = m_v6_4.group(3)
                password = m_v6_4.group(4)
            else:
                if "#" in rest:
                    rest, frag = rest.split("#", 1)
                    if not custom_label and frag.strip():
                        custom_label = frag.strip()
                rest_hp = rest.split("/", 1)[0].strip()
                hp = _parse_host_port(rest_hp)
                if hp is None:
                    return None
                host, port = hp
        elif "@" not in rest and not rest.startswith("[") and rest.count(":") >= 3:
            cparts = rest.split(":", 3)
            if cparts[1].isdigit():
                hp = _parse_host_port(f"{cparts[0]}:{cparts[1]}")
                if hp is None:
                    return None
                host, port = hp
                username = cparts[2]
                password = cparts[3]
            else:
                return None
        elif "@" in rest:
            userinfo, hostport = rest.rsplit("@", 1)
            if "#" in hostport:
                hostport, frag = hostport.split("#", 1)
                if not custom_label and frag.strip():
                    custom_label = frag.strip()
            if "/" in hostport:
                hostport = hostport.split("/", 1)[0]
            hp = _parse_host_port(hostport)
            if hp is None:
                return None
            host, port = hp
            if ":" in userinfo:
                u_raw, p_raw = userinfo.split(":", 1)
            else:
                u_raw, p_raw = userinfo, ""
            username = unquote(u_raw)
            password = unquote(p_raw)
        else:
            if "#" in rest:
                rest, frag = rest.split("#", 1)
                if not custom_label and frag.strip():
                    custom_label = frag.strip()
            if "/" in rest:
                rest = rest.split("/", 1)[0]
            hp = _parse_host_port(rest)
            if hp is None:
                return None
            host, port = hp
    elif "@" in raw:
        userinfo, hostport = raw.rsplit("@", 1)
        hp = _parse_host_port(hostport)
        if hp is None:
            return None
        host, port = hp
        if ":" in userinfo:
            u_raw, p_raw = userinfo.split(":", 1)
        else:
            u_raw, p_raw = userinfo, ""
        username = unquote(u_raw)
        password = unquote(p_raw)
        scheme = "socks5h" if port in SOCKS_DEFAULT_PORTS else "http"
    else:
        if raw.startswith("["):
            m_v6 = re.match(r"^\[([^\]]+)\]:(\d+)(?::([^:]*):(.*))?$", raw)
            if not m_v6:
                return None
            hp = _parse_host_port(f"[{m_v6.group(1)}]:{m_v6.group(2)}")
            if hp is None:
                return None
            host, port = hp
            username = m_v6.group(3) or ""
            password = m_v6.group(4) or ""
        else:
            parts = raw.split(":", 3)
            if len(parts) == 2:
                hp = _parse_host_port(raw)
                if hp is None:
                    return None
                host, port = hp
            elif len(parts) == 4:
                hp = _parse_host_port(f"{parts[0]}:{parts[1]}")
                if hp is None:
                    return None
                host, port = hp
                username = parts[2]
                password = parts[3]
            elif len(parts) == 3:
                hp = _parse_host_port(f"{parts[0]}:{parts[1]}")
                if hp is None:
                    return None
                host, port = hp
                username = parts[2]
            else:
                return None
        scheme = "socks5h" if port in SOCKS_DEFAULT_PORTS else "http"

    tor_isolate = bool(port in TOR_ISOLATE_PORTS and _is_loopback_host(host))
    secrets = [password] if password else None
    safe_custom = redact_proxy_secrets(custom_label, secrets).strip() if custom_label else ""
    label = safe_custom or _default_proxy_label(scheme, host, port, tor_isolate)

    return {
        "id": uuid.uuid4().hex[:12],
        "label": label,
        "scheme": scheme,
        "host": host,
        "port": port,
        "username": username,
        "password": password,
        "enabled": True,
        "tor_isolate": tor_isolate,
        "priority": 0,
        "last_ip": "",
        "last_latency_ms": None,
        "last_ok_at": 0.0,
        "last_error": "",
        "created_at": time.time(),
    }


def parse_proxy_bulk(text: str) -> list[dict[str, Any]]:
    """Parse multi-line proxy list text into normalized proxy dictionaries."""
    if not text:
        return []
    parsed: list[dict[str, Any]] = []
    for raw_line in str(text).splitlines():
        item = parse_proxy_line(raw_line)
        if item is not None:
            parsed.append(item)
    return parsed


# ── Pure-Socket RFC 1928 / RFC 1929 SOCKS5 Client & Local HTTP Relay ──────


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("Unexpected EOF during SOCKS5 handshake")
        buf.extend(chunk)
    return bytes(buf)


def connect_via_socks5(
    socks_host: str,
    socks_port: int,
    target_host: str,
    target_port: int,
    *,
    username: str = "",
    password: str = "",
    remote_dns: bool = True,
    timeout: float = 15.0,
) -> socket.socket:
    """Open a TCP stream to (target_host, target_port) through a SOCKS5 server (RFC 1928 + RFC 1929)."""
    sock = socket.create_connection((socks_host, int(socks_port)), timeout=timeout)
    try:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass

        has_auth = bool(username or password)
        if has_auth:
            sock.sendall(b"\x05\x02\x00\x02")
        else:
            sock.sendall(b"\x05\x01\x00")

        ver, method = _recv_exact(sock, 2)
        if ver != 0x05 or method == 0xFF:
            raise PermissionError("SOCKS5 server rejected authentication methods")

        if method == 0x02:
            u_bytes = username.encode("utf-8")
            p_bytes = password.encode("utf-8")
            if len(u_bytes) > 255 or len(p_bytes) > 255:
                raise ValueError("SOCKS5 credentials exceed 255-byte RFC 1929 limit")
            sock.sendall(bytes([0x01, len(u_bytes)]) + u_bytes + bytes([len(p_bytes)]) + p_bytes)
            auth_ver, auth_status = _recv_exact(sock, 2)
            if auth_ver not in (0x01, 0x05) or auth_status != 0x00:
                raise PermissionError("SOCKS5 username/password authentication failed")
        elif method != 0x00:
            raise OSError(f"Unsupported SOCKS5 auth method: {method}")

        clean_target = target_host.strip().strip("[]")
        addr_payload: bytes
        try:
            ip_obj = ipaddress.ip_address(clean_target)
            if isinstance(ip_obj, ipaddress.IPv4Address):
                addr_payload = b"\x01" + ip_obj.packed
            else:
                addr_payload = b"\x04" + ip_obj.packed
        except ValueError:
            if remote_dns:
                dom_bytes = clean_target.encode("idna")
                if not dom_bytes or len(dom_bytes) > 255:
                    raise ValueError("Invalid target domain length for SOCKS5")
                addr_payload = bytes([0x03, len(dom_bytes)]) + dom_bytes
            else:
                infos = socket.getaddrinfo(clean_target, target_port, type=socket.SOCK_STREAM)
                resolved_ip = ipaddress.ip_address(infos[0][4][0])
                if isinstance(resolved_ip, ipaddress.IPv4Address):
                    addr_payload = b"\x01" + resolved_ip.packed
                else:
                    addr_payload = b"\x04" + resolved_ip.packed

        req = b"\x05\x01\x00" + addr_payload + struct.pack("!H", int(target_port))
        sock.sendall(req)

        r_ver, rep, _rsv, atyp = _recv_exact(sock, 4)
        if r_ver != 0x05 or rep != 0x00:
            raise ConnectionError(f"SOCKS5 upstream connect failed (reply={rep})")

        if atyp == 0x01:
            _recv_exact(sock, 4 + 2)
        elif atyp == 0x04:
            _recv_exact(sock, 16 + 2)
        elif atyp == 0x03:
            dlen = _recv_exact(sock, 1)[0]
            _recv_exact(sock, dlen + 2)
        else:
            raise OSError(f"Unknown SOCKS5 address type: {atyp}")

        return sock
    except BaseException:
        try:
            sock.close()
        except OSError:
            pass
        raise


def _pump_bidirectional(
    sock_a: socket.socket,
    sock_b: socket.socket,
    *,
    idle_timeout: float = 120.0,
    stop_on_b_eof: bool = False,
) -> None:
    """Relay bytes bi-directionally between sock_a (client) and sock_b (upstream) until EOF or error."""
    sock_a.setblocking(False)
    sock_b.setblocking(False)
    open_readers: list[socket.socket] = [sock_a, sock_b]
    while len(open_readers) == 2:
        readable, _, exceptional = select.select(open_readers, [], open_readers, idle_timeout)
        if exceptional or not readable:
            break
        for src in readable:
            dst = sock_b if src is sock_a else sock_a
            try:
                data = src.recv(65536)
            except BlockingIOError:
                continue
            except OSError:
                return
            if not data:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                if stop_on_b_eof and src is sock_b:
                    return
                open_readers.remove(src)
                break
            try:
                dst.setblocking(True)
                dst.settimeout(30.0)
                dst.sendall(data)
                dst.setblocking(False)
            except OSError:
                return

    # Drain the remaining half-closed direction until EOF or idle timeout. A client that half-closes
    # (SHUT_WR) right after sending its request must still receive the COMPLETE response, even when the
    # origin takes longer than a few hundred ms to answer or streams for longer than a few seconds.
    if len(open_readers) == 1:
        rem_src = open_readers[0]
        rem_dst = sock_b if rem_src is sock_a else sock_a
        drain_idle = max(0.5, float(idle_timeout))
        while True:
            rdy, _, exc = select.select([rem_src], [], [rem_src], drain_idle)
            if exc or not rdy:
                break
            try:
                data = rem_src.recv(65536)
            except BlockingIOError:
                continue
            except OSError:
                break
            if not data:
                break
            try:
                rem_dst.setblocking(True)
                rem_dst.settimeout(10.0)
                rem_dst.sendall(data)
                rem_dst.setblocking(False)
            except OSError:
                break


class _RelayTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = os.name != "nt"
    daemon_threads = True

    def server_bind(self) -> None:
        # On Windows, SO_REUSEADDR allows dual-binding / hijacking an already-bound loopback port.
        # Enforce allow_reuse_address=False and SO_EXCLUSIVEADDRUSE so LocalSocksHttpRelay never collides.
        if os.name == "nt":
            self.allow_reuse_address = False
            excl_opt = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
            if excl_opt is not None:
                try:
                    self.socket.setsockopt(socket.SOL_SOCKET, int(excl_opt), 1)
                except OSError:
                    pass
        else:
            self.allow_reuse_address = True
        super().server_bind()


class LocalSocksHttpRelay:
    """Thread-safe local 127.0.0.1:<ephemeral> HTTP & CONNECT proxy tunneling to an upstream SOCKS5 server."""

    def __init__(
        self,
        socks_host: str,
        socks_port: int,
        *,
        username: str = "",
        password: str = "",
        remote_dns: bool = True,
        connect_timeout: float = 15.0,
    ) -> None:
        self.socks_host = str(socks_host)
        self.socks_port = int(socks_port)
        self.username = str(username or "")
        self.password = str(password or "")
        self.remote_dns = bool(remote_dns)
        self.connect_timeout = float(connect_timeout)

        self._lock = threading.Lock()
        self._closed = False
        self._active_socks: set[socket.socket] = set()
        self.active_connections = 0
        self.last_used_mono = time.monotonic()

        relay = self

        class _Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                relay._handle_client(self.request)

        self._server = _RelayTCPServer(("127.0.0.1", 0), _Handler)
        self.port: int = int(self._server.server_address[1])
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.2},
            name=f"aether-socks-relay-{self.port}",
            daemon=True,
        )
        self._thread.start()

    @property
    def proxy_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def is_closed(self) -> bool:
        with self._lock:
            return self._closed

    def _register_sock(self, sock: socket.socket) -> bool:
        with self._lock:
            if self._closed:
                return False
            self._active_socks.add(sock)
            return True

    def _unregister_sock(self, sock: socket.socket) -> None:
        with self._lock:
            self._active_socks.discard(sock)

    def _handle_client(self, client_sock: socket.socket) -> None:
        if not self._register_sock(client_sock):
            try:
                client_sock.close()
            except OSError:
                pass
            return

        with self._lock:
            self.active_connections += 1
            self.last_used_mono = time.monotonic()

        upstream_sock: socket.socket | None = None
        try:
            client_sock.settimeout(15.0)
            try:
                client_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass

            buf = bytearray()
            while b"\r\n\r\n" not in buf:
                if len(buf) > 65536:
                    client_sock.sendall(b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n")
                    return
                chunk = client_sock.recv(8192)
                if not chunk:
                    return
                buf.extend(chunk)

            hdr_end = buf.index(b"\r\n\r\n")
            raw_hdrs = bytes(buf[:hdr_end]).decode("iso-8859-1", errors="replace")
            initial_body = bytes(buf[hdr_end + 4 :])
            lines = raw_hdrs.split("\r\n")
            if not lines or not lines[0]:
                return
            req_parts = lines[0].split(" ", 2)
            if len(req_parts) < 2:
                client_sock.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                return

            method = req_parts[0].upper()
            target = req_parts[1]
            http_ver = req_parts[2] if len(req_parts) > 2 else "HTTP/1.1"

            if method == "CONNECT":
                hp = _parse_host_port(target)
                if hp is None:
                    # Fallback when port omitted on CONNECT (bare hostname or bracketed/bare IPv6 literal)
                    raw_t = target.strip()
                    bare_t = raw_t.strip("[]")
                    is_v6_literal = False
                    try:
                        is_v6_literal = isinstance(ipaddress.ip_address(bare_t), ipaddress.IPv6Address)
                    except ValueError:
                        is_v6_literal = False
                    if not bare_t or (":" in bare_t and not is_v6_literal) or any(ch.isspace() for ch in bare_t):
                        client_sock.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                        return
                    t_host = bare_t
                    t_port = 443
                else:
                    t_host, t_port = hp

                try:
                    upstream_sock = connect_via_socks5(
                        self.socks_host,
                        self.socks_port,
                        t_host,
                        t_port,
                        username=self.username,
                        password=self.password,
                        remote_dns=self.remote_dns,
                        timeout=self.connect_timeout,
                    )
                except Exception:
                    try:
                        client_sock.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                    except OSError:
                        pass
                    return

                if not self._register_sock(upstream_sock):
                    return

                client_sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                if initial_body:
                    upstream_sock.sendall(initial_body)
                _pump_bidirectional(client_sock, upstream_sock)
                return

            # Plain HTTP proxy request (e.g. GET http://example.com/path HTTP/1.1)
            is_absolute_form = bool(re.match(r"^[A-Za-z][A-Za-z0-9+.\-]*://", target))
            try:
                parsed = urlsplit(target)
                t_host = parsed.hostname or ""
                t_port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
            except ValueError:
                client_sock.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                return
            if not is_absolute_form:
                t_host = ""
                t_port = 80
            if not t_host:
                # Check Host header if origin-form was sent
                for hline in lines[1:]:
                    if hline.lower().startswith("host:"):
                        hval = hline.split(":", 1)[1].strip()
                        hp = _parse_host_port(hval)
                        if hp is not None:
                            t_host, t_port = hp
                        else:
                            bare_h = hval.strip("[]")
                            is_v6_h = False
                            try:
                                is_v6_h = isinstance(ipaddress.ip_address(bare_h), ipaddress.IPv6Address)
                            except ValueError:
                                is_v6_h = False
                            if bare_h and (":" not in bare_h or is_v6_h) and not any(ch.isspace() for ch in bare_h):
                                t_host = bare_h
                        break
            if not t_host:
                client_sock.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                return

            # urlsplit (not urlparse) keeps RFC 3986 ';' path parameters (e.g. ';jsessionid=...') intact
            origin_path = (parsed.path or "/") if is_absolute_form else (target if target.startswith("/") else "/")
            if is_absolute_form and parsed.query:
                origin_path = f"{origin_path}?{parsed.query}"
            default_port = 443 if (is_absolute_form and parsed.scheme.lower() == "https") else 80
            host_hdr_val = _format_host_for_url(t_host) + ("" if int(t_port) == default_port else f":{int(t_port)}")

            try:
                upstream_sock = connect_via_socks5(
                    self.socks_host,
                    self.socks_port,
                    t_host,
                    t_port,
                    username=self.username,
                    password=self.password,
                    remote_dns=self.remote_dns,
                    timeout=self.connect_timeout,
                )
            except Exception:
                try:
                    client_sock.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                except OSError:
                    pass
                return

            if not self._register_sock(upstream_sock):
                return

            out_lines = [f"{method} {origin_path} {http_ver}"]
            has_conn_hdr = False
            has_host_hdr = False
            for hline in lines[1:]:
                low_h = hline.lower()
                if low_h.startswith(("proxy-connection:", "proxy-authorization:", "proxy-authenticate:", "keep-alive:")):
                    continue
                if low_h.startswith("connection:"):
                    if not has_conn_hdr:
                        out_lines.append("Connection: close")
                    has_conn_hdr = True
                    continue
                if low_h.startswith("host:"):
                    # RFC 9112 §3.2.2: absolute-form authority overrides any client-sent Host header
                    if not has_host_hdr:
                        out_lines.append(f"Host: {host_hdr_val}" if is_absolute_form else hline)
                    has_host_hdr = True
                    continue
                out_lines.append(hline)
            if not has_host_hdr:
                out_lines.insert(1, f"Host: {host_hdr_val}")
            if not has_conn_hdr:
                out_lines.append("Connection: close")
            rebuilt = ("\r\n".join(out_lines) + "\r\n\r\n").encode("iso-8859-1") + initial_body
            upstream_sock.sendall(rebuilt)
            _pump_bidirectional(client_sock, upstream_sock, stop_on_b_eof=True)
        except OSError:
            pass
        finally:
            if upstream_sock is not None:
                self._unregister_sock(upstream_sock)
                try:
                    upstream_sock.close()
                except OSError:
                    pass
            self._unregister_sock(client_sock)
            try:
                client_sock.close()
            except OSError:
                pass
            with self._lock:
                self.active_connections = max(0, self.active_connections - 1)
                self.last_used_mono = time.monotonic()

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            socks = list(self._active_socks)
            self._active_socks.clear()
        for s in socks:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                s.close()
            except OSError:
                pass
        try:
            self._server.shutdown()
        except Exception:
            pass
        try:
            self._server.server_close()
        except Exception:
            pass
        if self._thread.is_alive() and threading.current_thread() is not self._thread:
            self._thread.join(timeout=2.0)


_GLOBAL_RELAY_LOCK = threading.Lock()
_GLOBAL_RELAYS: dict[tuple[str, int, str, str, bool], LocalSocksHttpRelay] = {}
_MAX_CACHED_RELAYS = 12


def _acquire_socks_http_relay(
    *,
    socks_host: str,
    socks_port: int,
    username: str,
    password: str,
    remote_dns: bool,
    registry: dict[tuple[str, int, str, str, bool], LocalSocksHttpRelay] | None = None,
    lock: threading.Lock | None = None,
) -> LocalSocksHttpRelay:
    reg = _GLOBAL_RELAYS if registry is None else registry
    lk = _GLOBAL_RELAY_LOCK if lock is None else lock
    key = (socks_host, int(socks_port), username, password, bool(remote_dns))
    to_close: list[LocalSocksHttpRelay] = []
    with lk:
        existing = reg.get(key)
        if existing is not None and not existing.is_closed:
            existing.last_used_mono = time.monotonic()
            return existing
        relay = LocalSocksHttpRelay(
            socks_host,
            int(socks_port),
            username=username,
            password=password,
            remote_dns=remote_dns,
        )
        reg[key] = relay
        if len(reg) > _MAX_CACHED_RELAYS:
            idle_keys = sorted(
                (k for k, r in reg.items() if k != key and r.active_connections == 0),
                key=lambda k: reg[k].last_used_mono,
            )
            while len(reg) > _MAX_CACHED_RELAYS and idle_keys:
                evict_k = idle_keys.pop(0)
                evicted = reg.pop(evict_k, None)
                if evicted is not None:
                    to_close.append(evicted)
    for r in to_close:
        r.close()
    return relay


def _shutdown_global_relays() -> None:
    with _GLOBAL_RELAY_LOCK:
        relays = list(_GLOBAL_RELAYS.values())
        _GLOBAL_RELAYS.clear()
    for r in relays:
        r.close()


atexit.register(_shutdown_global_relays)


def ensure_chromium_proxy_endpoint(route: RouteSpec) -> tuple[str, str, str]:
    """Return (proxy_server_arg, auth_user, auth_pass) suitable for Chromium --proxy-server.

    Chromium natively handles HTTP/HTTPS proxies (with CDP Fetch.authRequired credentials) and
    unauthenticated socks5:// proxies, but cannot authenticate RFC 1929 SOCKS5 directly. When a
    SOCKS5 route carries credentials, this spins up an on-demand 127.0.0.1 HTTP CONNECT relay.
    """
    if route is None or route.is_direct or not route.proxy_url:
        return ("", "", "")
    scheme = (route.scheme or "").strip().lower()
    host = route.host
    port = int(route.port or 0)
    username = route.username or ""
    password = route.password or ""
    if not scheme or not host or port <= 0:
        parsed = urlparse(route.proxy_url)
        scheme = scheme or (parsed.scheme or "").lower()
        host = host or (parsed.hostname or "")
        port = port or int(parsed.port or 0)
        if not username and parsed.username:
            username = unquote(parsed.username)
        if not password and parsed.password:
            password = unquote(parsed.password)

    if scheme in ("socks5", "socks5h"):
        if username or password:
            relay = _acquire_socks_http_relay(
                socks_host=host,
                socks_port=port,
                username=username,
                password=password,
                remote_dns=(scheme != "socks5"),
            )
            return (relay.proxy_url, "", "")
        return (f"socks5://{_format_host_for_url(host)}:{port}", "", "")

    return (f"{scheme}://{_format_host_for_url(host)}:{port}", username, password)


# ── ProxyManager ───────────────────────────────────────────────────────────


class ProxyManager:
    """Thread-safe proxy pool, health/quarantine tracker, and quota-aware route selector."""

    def __init__(
        self,
        db: Database,
        quotas: QuotaTracker,
        *,
        max_rotating_attempts_per_proxy: int = 4,
    ) -> None:
        self.db = db
        self.quotas = quotas
        self.max_rotating_attempts_per_proxy = max(1, int(max_rotating_attempts_per_proxy))

        self._lock = threading.RLock()
        self._failure_counts: dict[str, int] = {}
        self._quarantined_until: dict[str, float] = {}
        self._last_used_mono: dict[str, float] = {}
        self._rr_index: int = 0
        self._state_gen: int = 0

        self._relay_lock = threading.Lock()
        self._relays: dict[tuple[str, int, str, str, bool], LocalSocksHttpRelay] = {}

    def state_generation(self, *, now: float | None = None) -> int:
        """Return monotonic generation counter reflecting pool CRUD and quarantine expiry/state transitions."""
        ts = time.time() if now is None else now
        with self._lock:
            expired = [pid for pid, until in self._quarantined_until.items() if 0.0 < until <= ts]
            if expired:
                for pid in expired:
                    self._quarantined_until.pop(pid, None)
                self._state_gen += 1
            return self._state_gen

    @staticmethod
    def _is_rotating_proxy(proxy: dict[str, Any]) -> bool:
        if bool(proxy.get("tor_isolate")):
            return True
        u = str(proxy.get("username") or "")
        p = str(proxy.get("password") or "")
        return any(tok in u or tok in p for tok in ("{session}", "{rand}"))

    @staticmethod
    def _build_proxy_url(scheme: str, host: str, port: int, username: str, password: str) -> str:
        norm_scheme = "socks5h" if scheme.lower() == "socks5" else scheme.lower()
        h_fmt = _format_host_for_url(host)
        if username or password:
            u_enc = quote(username, safe="")
            p_enc = quote(password, safe="")
            return f"{norm_scheme}://{u_enc}:{p_enc}@{h_fmt}:{int(port)}"
        return f"{norm_scheme}://{h_fmt}:{int(port)}"

    @staticmethod
    def _build_redacted_url(scheme: str, host: str, port: int) -> str:
        norm_scheme = "socks5h" if scheme.lower() == "socks5" else scheme.lower()
        return f"{norm_scheme}://{_format_host_for_url(host)}:{int(port)}"

    def _mint_route_spec(self, proxy: dict[str, Any], *, fixed_token: str = "") -> RouteSpec:
        pid = str(proxy["id"])
        scheme = str(proxy.get("scheme") or "http").lower()
        host = str(proxy.get("host") or "")
        port = int(proxy.get("port") or 0)
        raw_user = str(proxy.get("username") or "")
        raw_pass = str(proxy.get("password") or "")
        secrets = [raw_pass] if raw_pass else None
        base_label = redact_proxy_secrets(
            str(proxy.get("label") or "") or _default_proxy_label(scheme, host, port, bool(proxy.get("tor_isolate"))),
            secrets,
        )

        if self._is_rotating_proxy(proxy):
            tok = fixed_token or uuid.uuid4().hex[:8]
            route_id = f"{pid}#{tok}"
            has_tpl = any(t in raw_user or t in raw_pass for t in ("{session}", "{rand}"))
            if has_tpl:
                eff_user = raw_user.replace("{session}", tok).replace("{rand}", tok)
                eff_pass = raw_pass.replace("{session}", tok).replace("{rand}", tok)
            else:
                # Tor IsolateSOCKSAuth: distinct SOCKS5 credentials isolate exit circuits cleanly
                eff_user = f"{raw_user}-{tok}" if raw_user else f"aether-{tok}"
                eff_pass = raw_pass if raw_pass else tok
        else:
            route_id = pid
            eff_user = raw_user
            eff_pass = raw_pass

        proxy_url = normalize_proxy_url(self._build_proxy_url(scheme, host, port, eff_user, eff_pass))
        redacted_url = self._build_redacted_url(scheme, host, port)
        return RouteSpec(
            route_id=route_id,
            label=base_label,
            proxy_url=proxy_url,
            redacted_url=redacted_url,
            is_direct=False,
            scheme="socks5h" if scheme == "socks5" else scheme,
            host=host,
            port=port,
            username=eff_user,
            password=eff_pass,
        )

    def _to_ui_proxy(self, proxy: dict[str, Any], now: float | None = None) -> dict[str, Any]:
        ts = time.time() if now is None else now
        pid = str(proxy["id"])
        with self._lock:
            q_until = float(self._quarantined_until.get(pid, 0.0))
            if q_until > 0.0 and q_until <= ts:
                self._quarantined_until.pop(pid, None)
                self._state_gen += 1
                q_until = 0.0
        is_quarantined = q_until > ts
        enabled = bool(proxy.get("enabled", True))
        raw_user = str(proxy.get("username") or "")
        raw_pass = str(proxy.get("password") or "")
        secrets = [raw_pass] if raw_pass else None
        scheme = str(proxy.get("scheme") or "http").lower()
        host = str(proxy.get("host") or "")
        port = int(proxy.get("port") or 0)
        label = redact_proxy_secrets(
            str(proxy.get("label") or "") or _default_proxy_label(scheme, host, port, bool(proxy.get("tor_isolate"))),
            secrets,
        )
        last_err = redact_proxy_secrets(str(proxy.get("last_error") or ""), secrets)
        return {
            "id": pid,
            "label": label,
            "scheme": scheme,
            "host": host,
            "port": port,
            "has_auth": bool(raw_user or raw_pass),
            "enabled": enabled,
            "tor_isolate": bool(proxy.get("tor_isolate", False)),
            "rotating": self._is_rotating_proxy(proxy),
            "priority": int(proxy.get("priority") or 0),
            "redacted_url": self._build_redacted_url(scheme, host, port),
            "last_ip": str(proxy.get("last_ip") or ""),
            "last_latency_ms": proxy.get("last_latency_ms"),
            "last_ok_at": float(proxy.get("last_ok_at") or 0.0),
            "last_error": last_err,
            "created_at": float(proxy.get("created_at") or 0.0),
            "quarantined": is_quarantined,
            "quarantined_until": q_until if is_quarantined else 0.0,
            "quarantine_remaining": max(0, int(round(q_until - ts))) if is_quarantined else 0,
            "healthy": bool(enabled and not is_quarantined),
        }

    # ── CRUD Operations ────────────────────────────────────────────────

    def list_proxies(self, *, for_ui: bool = True) -> list[dict[str, Any]]:
        rows = self.db.list_proxies()
        if not for_ui:
            now = time.time()
            out: list[dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                q_rem = self.get_quarantine_remaining(str(r["id"]), now=now)
                d["quarantined"] = q_rem > 0.0
                d["healthy"] = bool(d.get("enabled", True) and q_rem <= 0.0)
                out.append(d)
            return out
        now = time.time()
        return [self._to_ui_proxy(r, now=now) for r in rows]

    @staticmethod
    def _dedup_key(proxy: dict[str, Any]) -> tuple[str, str, int, str, str]:
        scheme = str(proxy.get("scheme") or "http").lower()
        norm_s = "socks5h" if scheme == "socks5" else scheme
        return (
            norm_s,
            str(proxy.get("host") or "").lower(),
            int(proxy.get("port") or 0),
            str(proxy.get("username") or ""),
            str(proxy.get("password") or ""),
        )

    def add_proxies(self, raw_text: str) -> list[dict[str, Any]]:
        parsed = parse_proxy_bulk(raw_text)
        if not parsed:
            non_comment = [
                ln.strip()
                for ln in str(raw_text or "").splitlines()
                if ln.strip() and not ln.strip().startswith(("#", "//"))
            ]
            if non_comment:
                raise ValueError("No valid proxy entries found in input")
            return []

        with self._lock:
            existing = {self._dedup_key(p): p for p in self.db.list_proxies()}
            added_or_matched: list[dict[str, Any]] = []
            now = time.time()
            for idx, item in enumerate(parsed):
                dkey = self._dedup_key(item)
                if dkey in existing:
                    cur = existing[dkey]
                    added_or_matched.append(self._to_ui_proxy(cur, now=now))
                    continue
                item["created_at"] = now + (idx * 0.0001)
                self.db.upsert_proxy(item)
                existing[dkey] = item
                self._state_gen += 1
                added_or_matched.append(self._to_ui_proxy(item, now=now))
        return added_or_matched

    def add_preset(self, preset_id: str) -> dict[str, Any]:
        key = str(preset_id or "").strip().lower()
        spec = PROXY_PRESETS.get(key)
        if spec is None:
            raise ValueError(f"Unknown proxy preset: {preset_id}")
        with self._lock:
            for cur in self.db.list_proxies():
                cur_s = "socks5h" if cur["scheme"].lower() == "socks5" else cur["scheme"].lower()
                if (
                    cur_s == spec["scheme"]
                    and cur["host"].lower() == spec["host"].lower()
                    and int(cur["port"]) == int(spec["port"])
                    and not cur["username"]
                    and not cur["password"]
                ):
                    if not cur["enabled"] or bool(cur["tor_isolate"]) != bool(spec["tor_isolate"]) or cur.get("last_error"):
                        cur["enabled"] = True
                        cur["tor_isolate"] = bool(spec["tor_isolate"])
                        cur["last_error"] = ""
                        self.db.upsert_proxy(cur)
                        self._state_gen += 1
                    self.clear_quarantine(str(cur["id"]))
                    return self._to_ui_proxy(cur)

            entry = {
                "id": uuid.uuid4().hex[:12],
                "label": spec["label"],
                "scheme": spec["scheme"],
                "host": spec["host"],
                "port": int(spec["port"]),
                "username": spec["username"],
                "password": spec["password"],
                "enabled": True,
                "tor_isolate": bool(spec["tor_isolate"]),
                "priority": int(spec.get("priority", 0)),
                "last_ip": "",
                "last_latency_ms": None,
                "last_ok_at": 0.0,
                "last_error": "",
                "created_at": time.time(),
            }
            self.db.upsert_proxy(entry)
            self._state_gen += 1
            return self._to_ui_proxy(entry)

    def update_proxy(self, proxy_id: str, patch: dict[str, Any]) -> dict[str, Any] | None:
        pid = str(proxy_id or "").strip()
        if not pid or not isinstance(patch, dict):
            return None
        with self._lock:
            target = next((p for p in self.db.list_proxies() if str(p["id"]) == pid), None)
            if target is None:
                return None

            was_enabled = bool(target.get("enabled", True))
            old_host = str(target["host"])
            old_port = int(target["port"])
            endpoint_changed = False
            if "scheme" in patch and patch["scheme"]:
                sc = str(patch["scheme"]).strip().lower()
                if sc not in SUPPORTED_PROXY_SCHEMES:
                    raise ValueError(f"Unsupported proxy scheme: {sc}")
                if sc != target["scheme"]:
                    target["scheme"] = sc
                    endpoint_changed = True
            if "host" in patch and patch["host"]:
                nh = str(patch["host"]).strip().strip("[]").lower()
                if nh != target["host"]:
                    target["host"] = nh
                    endpoint_changed = True
            if "port" in patch and patch["port"] is not None:
                np = int(patch["port"])
                if np < 1 or np > 65535:
                    raise ValueError("Proxy port must be between 1 and 65535")
                if np != int(target["port"]):
                    target["port"] = np
                    endpoint_changed = True
            if "username" in patch and patch["username"] is not None:
                nu = str(patch["username"])
                if nu != target["username"]:
                    target["username"] = nu
                    endpoint_changed = True
            if "password" in patch and patch["password"] is not None:
                npw = str(patch["password"])
                if npw != target["password"]:
                    target["password"] = npw
                    endpoint_changed = True
            if "enabled" in patch:
                target["enabled"] = bool(patch["enabled"])
            if "tor_isolate" in patch:
                target["tor_isolate"] = bool(patch["tor_isolate"])
            if "priority" in patch and patch["priority"] is not None:
                target["priority"] = int(patch["priority"])
            if "label" in patch and patch["label"] is not None:
                secrets = [target["password"]] if target["password"] else None
                clean_lbl = redact_proxy_secrets(str(patch["label"]), secrets).strip()
                target["label"] = clean_lbl or _default_proxy_label(
                    target["scheme"],
                    target["host"],
                    int(target["port"]),
                    bool(target["tor_isolate"]),
                )

            enabled_turned_on = (not was_enabled and bool(target["enabled"])) or bool(patch.get("enabled"))
            if endpoint_changed:
                target["last_error"] = ""
                target["last_ip"] = ""
                target["last_latency_ms"] = None
                target["last_ok_at"] = 0.0
                if hasattr(self.quotas, "clear_route_cooldowns"):
                    self.quotas.clear_route_cooldowns(pid)
            elif enabled_turned_on:
                target["last_error"] = ""

            if endpoint_changed or enabled_turned_on:
                self.clear_quarantine(pid)
            if endpoint_changed or not target["enabled"]:
                self._close_relays_for_host_port(old_host, old_port)
                if (target["host"], int(target["port"])) != (old_host, old_port):
                    self._close_relays_for_host_port(str(target["host"]), int(target["port"]))

            self.db.upsert_proxy(target)
            self._state_gen += 1
            return self._to_ui_proxy(target)

    def remove_proxy(self, proxy_id: str) -> bool:
        pid = str(proxy_id or "").strip()
        if not pid:
            return False
        with self._lock:
            target = next((p for p in self.db.list_proxies() if str(p["id"]) == pid), None)
            removed = self.db.delete_proxy(pid)
            self._failure_counts.pop(pid, None)
            self._quarantined_until.pop(pid, None)
            self._last_used_mono.pop(pid, None)
            if removed or target is not None:
                self._state_gen += 1
                if hasattr(self.quotas, "clear_route_cooldowns"):
                    self.quotas.clear_route_cooldowns(pid)
        if target is not None:
            self._close_relays_for_host_port(str(target["host"]), int(target["port"]))
        return removed

    def clear_proxies(self) -> int:
        with self._lock:
            count = self.db.clear_proxies()
            self._failure_counts.clear()
            self._quarantined_until.clear()
            self._last_used_mono.clear()
            self._state_gen += 1
            if hasattr(self.quotas, "clear_route_cooldowns"):
                self.quotas.clear_route_cooldowns(None)
        self._close_all_relays()
        _shutdown_global_relays()
        return count

    # ── Quarantine & Health Tracking ───────────────────────────────────

    def get_quarantine_remaining(self, route_or_proxy_id: str, *, now: float | None = None) -> float:
        pid = base_proxy_id(route_or_proxy_id)
        if pid == "direct":
            return 0.0
        ts = time.time() if now is None else now
        with self._lock:
            until = float(self._quarantined_until.get(pid, 0.0))
            if until <= ts:
                if until > 0.0:
                    self._quarantined_until.pop(pid, None)
                    self._state_gen += 1
                return 0.0
            return until - ts

    def is_quarantined(self, route_or_proxy_id: str) -> bool:
        return self.get_quarantine_remaining(route_or_proxy_id) > 0.0

    def clear_quarantine(self, proxy_id: str | None = None) -> None:
        with self._lock:
            if proxy_id is None:
                if self._failure_counts or self._quarantined_until:
                    self._state_gen += 1
                self._failure_counts.clear()
                self._quarantined_until.clear()
            else:
                pid = base_proxy_id(proxy_id)
                had_f = self._failure_counts.pop(pid, None) is not None
                had_q = self._quarantined_until.pop(pid, None) is not None
                if had_f or had_q:
                    self._state_gen += 1

    def report_route_failure(self, route_id: str, error: str = "") -> float:
        """Record a transport/connect failure for route_id with 120s -> 300s -> 900s quarantine backoff."""
        pid = base_proxy_id(route_id)
        if pid == "direct":
            return 0.0
        now = time.time()
        with self._lock:
            strikes = int(self._failure_counts.get(pid, 0)) + 1
            self._failure_counts[pid] = strikes
            backoff = QUARANTINE_BACKOFF_SECONDS[min(strikes - 1, len(QUARANTINE_BACKOFF_SECONDS) - 1)]
            until = now + backoff
            self._quarantined_until[pid] = until
            self._state_gen += 1

            target = next((p for p in self.db.list_proxies() if str(p["id"]) == pid), None)
            if target is not None and error:
                secrets = [target["password"]] if target["password"] else None
                target["last_error"] = redact_proxy_secrets(error, secrets)[:300]
                self.db.upsert_proxy(target)
        return until

    def report_route_success(
        self,
        route_id: str,
        *,
        exit_ip: str = "",
        latency_ms: int | None = None,
    ) -> None:
        """Clear quarantine/failure streak for route_id and update health timestamp."""
        pid = base_proxy_id(route_id)
        if pid == "direct":
            return
        now = time.time()
        with self._lock:
            had_f = self._failure_counts.pop(pid, None) is not None
            had_q = self._quarantined_until.pop(pid, None) is not None
            if had_f or had_q:
                self._state_gen += 1
            target = next((p for p in self.db.list_proxies() if str(p["id"]) == pid), None)
            if target is not None:
                if target.get("last_error") or exit_ip or latency_ms is not None:
                    self._state_gen += 1
                target["last_ok_at"] = now
                target["last_error"] = ""
                if exit_ip:
                    target["last_ip"] = str(exit_ip)[:64]
                if latency_ms is not None:
                    target["last_latency_ms"] = max(1, int(latency_ms))
                self.db.upsert_proxy(target)

    def redact_error(self, text: str) -> str:
        """Redact any configured proxy credentials from an error message."""
        if not text:
            return ""
        secrets = [str(p["password"]) for p in self.db.list_proxies() if p.get("password")]
        return redact_proxy_secrets(text, secrets)

    # ── Route Selection & Failover ─────────────────────────────────────

    @staticmethod
    def _matches_hosts_filter(raw_filter: str, host_key: str, url: str) -> bool:
        filt = str(raw_filter or "").strip().lower()
        if not filt:
            return True
        tokens = [t.strip().lstrip("*.") for t in re.split(r"[,;\s]+", filt) if t.strip().lstrip("*.")]
        if not tokens:
            return True
        eff_hk = (host_key or (host_key_from_url(url) if url else "") or "").strip().lower()
        try:
            url_host = (urlparse(url).hostname or "").strip().lower() if url else ""
        except ValueError:
            url_host = ""
        if not eff_hk and not url_host:
            return False
        for tok in tokens:
            if eff_hk and tok == eff_hk:
                return True
            mapped_tok = host_key_from_url(tok if "://" in tok else f"https://{tok}/")
            if eff_hk and mapped_tok and mapped_tok == eff_hk:
                return True
            if url_host and (url_host == tok or url_host.endswith(f".{tok}")):
                return True
        return False

    def _get_healthy_proxies(self, now: float | None = None) -> list[dict[str, Any]]:
        ts = time.time() if now is None else now
        out: list[dict[str, Any]] = []
        for p in self.db.list_proxies():
            if not p.get("enabled", True):
                continue
            if self.get_quarantine_remaining(str(p["id"]), now=ts) > 0.0:
                continue
            out.append(p)
        return out

    def _route_for_proxy_if_eligible(
        self,
        proxy: dict[str, Any],
        *,
        host_key: str,
        excluded: set[str],
        now: float,
        fixed_token: str = "",
        ignore_cooldown: bool = False,
    ) -> RouteSpec | None:
        pid = str(proxy["id"])
        if pid in excluded:
            return None
        if not ignore_cooldown and host_key and self.quotas.get_active_cooldown(host_key, pid) > now:
            return None
        if self._is_rotating_proxy(proxy):
            if fixed_token:
                cand_id = f"{pid}#{fixed_token}"
                if cand_id in excluded:
                    return None
                if not ignore_cooldown and host_key and self.quotas.get_active_cooldown(host_key, cand_id) > now:
                    return None
                return self._mint_route_spec(proxy, fixed_token=fixed_token)

            prior_attempts = sum(1 for r in excluded if r == pid or r.startswith(f"{pid}#"))
            if prior_attempts >= self.max_rotating_attempts_per_proxy:
                return None
            for _ in range(4):
                spec = self._mint_route_spec(proxy)
                if spec.route_id not in excluded and (
                    ignore_cooldown
                    or not host_key
                    or self.quotas.get_active_cooldown(host_key, spec.route_id) <= now
                ):
                    return spec
            return None

        return self._mint_route_spec(proxy)

    def select_route(
        self,
        settings: AppSettings,
        *,
        host_key: str = "",
        url: str = "",
        is_debrid: bool = False,
        exclude_routes: Iterable[str] | None = None,
        preferred_route_id: str = "",
        allow_direct_fallback: bool | None = None,
        sticky_preferred: bool = False,
    ) -> RouteSpec:
        """Choose the optimal direct or proxy route honoring bypasses, cooldowns, affinity, and quarantine."""
        if url and is_loopback_url(url):
            return RouteSpec.direct()
        if is_debrid and bool(getattr(settings, "proxy_bypass_debrid", True)):
            return RouteSpec.direct()

        mode = str(getattr(settings, "proxy_mode", "off") or "off").strip().lower()
        if mode not in ("auto_rotate", "always_proxy"):
            return RouteSpec.direct()

        eff_allow_direct = (mode != "always_proxy") if allow_direct_fallback is None else bool(allow_direct_fallback)
        eff_hk = (host_key or (host_key_from_url(url) if url else "") or "").strip().lower()
        if not self._matches_hosts_filter(getattr(settings, "proxy_hosts_filter", ""), eff_hk, url):
            return RouteSpec.direct()

        excluded = {str(r).strip() for r in (exclude_routes or ()) if str(r).strip()}
        pref = str(preferred_route_id or "").strip()
        now = time.time()

        # Sticky capture route affinity: reuse the exact healthy exit IP that minted an IP-bound CDN link,
        # even on global-quota hosts or when a sibling download later set a host cooldown on that route.
        if sticky_preferred and pref and pref not in excluded:
            with self._lock:
                if pref == "direct":
                    if mode == "auto_rotate":
                        return RouteSpec.direct()
                else:
                    healthy_sticky = self._get_healthy_proxies(now=now)
                    pref_pid = base_proxy_id(pref)
                    pref_tok = pref.split("#", 1)[1] if "#" in pref else ""
                    pref_proxy = next((p for p in healthy_sticky if str(p["id"]) == pref_pid), None)
                    if pref_proxy is not None:
                        spec = self._route_for_proxy_if_eligible(
                            pref_proxy,
                            host_key=eff_hk,
                            excluded=excluded,
                            now=now,
                            fixed_token=pref_tok,
                            ignore_cooldown=True,
                        )
                        if spec is not None:
                            self._last_used_mono[pref_pid] = time.monotonic()
                            return spec

        if mode == "auto_rotate" and not is_ip_scoped_quota_host(eff_hk, url):
            return RouteSpec.direct()

        with self._lock:
            healthy = self._get_healthy_proxies(now=now)

            # Honor capture/resume route affinity if preferred route is still healthy & uncooled
            if pref and pref not in excluded:
                if pref == "direct":
                    if mode == "auto_rotate" and (
                        not eff_hk or self.quotas.get_active_cooldown(eff_hk, "direct") <= now
                    ):
                        return RouteSpec.direct()
                else:
                    pref_pid = base_proxy_id(pref)
                    pref_tok = pref.split("#", 1)[1] if "#" in pref else ""
                    pref_proxy = next((p for p in healthy if str(p["id"]) == pref_pid), None)
                    if pref_proxy is not None:
                        spec = self._route_for_proxy_if_eligible(
                            pref_proxy,
                            host_key=eff_hk,
                            excluded=excluded,
                            now=now,
                            fixed_token=pref_tok,
                        )
                        if spec is not None:
                            self._last_used_mono[pref_pid] = time.monotonic()
                            return spec

            if mode == "auto_rotate":
                if "direct" not in excluded and (
                    not eff_hk or self.quotas.get_active_cooldown(eff_hk, "direct") <= now
                ):
                    return RouteSpec.direct()

                # Highest priority first, then least-recently-used, then creation order
                ordered = sorted(
                    healthy,
                    key=lambda p: (
                        -int(p.get("priority") or 0),
                        float(self._last_used_mono.get(str(p["id"]), 0.0)),
                        float(p.get("created_at") or 0.0),
                        str(p["id"]),
                    ),
                )
                for p in ordered:
                    spec = self._route_for_proxy_if_eligible(
                        p,
                        host_key=eff_hk,
                        excluded=excluded,
                        now=now,
                    )
                    if spec is not None:
                        self._last_used_mono[str(p["id"])] = time.monotonic()
                        return spec

                if eff_allow_direct:
                    return RouteSpec.direct()
                raise NoHealthyProxyError("No healthy non-cooled-down proxy route available")

            # mode == "always_proxy": round-robin across healthy proxies
            if healthy:
                n = len(healthy)
                start = self._rr_index % n
                for offset in range(n):
                    idx = (start + offset) % n
                    p = healthy[idx]
                    spec = self._route_for_proxy_if_eligible(
                        p,
                        host_key=eff_hk,
                        excluded=excluded,
                        now=now,
                    )
                    if spec is not None:
                        self._rr_index = (idx + 1) % n
                        self._last_used_mono[str(p["id"])] = time.monotonic()
                        return spec

            if eff_allow_direct:
                return RouteSpec.direct()
            raise NoHealthyProxyError("No healthy non-cooled-down proxy route available")

    def candidate_route_ids(
        self,
        settings: AppSettings,
        host_key: str = "",
        *,
        url: str = "",
        is_debrid: bool = False,
    ) -> list[str]:
        """Return ordered candidate base route IDs applicable for (settings, host_key, url)."""
        if url and is_loopback_url(url):
            return ["direct"]
        if is_debrid and bool(getattr(settings, "proxy_bypass_debrid", True)):
            return ["direct"]
        mode = str(getattr(settings, "proxy_mode", "off") or "off").strip().lower()
        if mode not in ("auto_rotate", "always_proxy"):
            return ["direct"]
        eff_hk = (host_key or (host_key_from_url(url) if url else "") or "").strip().lower()
        if mode == "auto_rotate" and not is_ip_scoped_quota_host(eff_hk, url):
            return ["direct"]
        if not self._matches_hosts_filter(getattr(settings, "proxy_hosts_filter", ""), eff_hk, url):
            return ["direct"]
        healthy_ids = [str(p["id"]) for p in self._get_healthy_proxies()]
        if mode == "auto_rotate":
            return ["direct", *healthy_ids]
        return healthy_ids

    def has_alternate_route(
        self,
        settings: AppSettings,
        host_key: str = "",
        tried_routes: Iterable[str] | None = None,
        *,
        url: str = "",
        is_debrid: bool = False,
    ) -> bool:
        """Return True if at least one untried, healthy, non-cooled-down route remains."""
        if url and is_loopback_url(url):
            return False
        if is_debrid and bool(getattr(settings, "proxy_bypass_debrid", True)):
            return False
        mode = str(getattr(settings, "proxy_mode", "off") or "off").strip().lower()
        tried = {str(r).strip() for r in (tried_routes or ()) if str(r).strip()}
        eff_hk = (host_key or (host_key_from_url(url) if url else "") or "").strip().lower()
        now = time.time()

        if mode not in ("auto_rotate", "always_proxy"):
            return "direct" not in tried and (
                not eff_hk or self.quotas.get_active_cooldown(eff_hk, "direct") <= now
            )
        if mode == "auto_rotate" and not is_ip_scoped_quota_host(eff_hk, url):
            return False
        if not self._matches_hosts_filter(getattr(settings, "proxy_hosts_filter", ""), eff_hk, url):
            return False

        if mode == "auto_rotate" and "direct" not in tried:
            if not eff_hk or self.quotas.get_active_cooldown(eff_hk, "direct") <= now:
                return True

        for p in self._get_healthy_proxies(now=now):
            spec = self._route_for_proxy_if_eligible(
                p,
                host_key=eff_hk,
                excluded=tried,
                now=now,
            )
            if spec is not None:
                return True
        return False

    # ── Chromium Relay Endpoint Management ─────────────────────────────

    def ensure_chromium_proxy_endpoint(self, route: RouteSpec) -> tuple[str, str, str]:
        """Return (proxy_server_arg, auth_user, auth_pass) managed by this ProxyManager instance."""
        if route is None or route.is_direct or not route.proxy_url:
            return ("", "", "")
        scheme = (route.scheme or "").strip().lower()
        host = route.host
        port = int(route.port or 0)
        username = route.username or ""
        password = route.password or ""
        if scheme in ("socks5", "socks5h"):
            if username or password:
                relay = _acquire_socks_http_relay(
                    socks_host=host,
                    socks_port=port,
                    username=username,
                    password=password,
                    remote_dns=(scheme != "socks5"),
                    registry=self._relays,
                    lock=self._relay_lock,
                )
                return (relay.proxy_url, "", "")
            return (f"socks5://{_format_host_for_url(host)}:{port}", "", "")
        return (f"{scheme}://{_format_host_for_url(host)}:{port}", username, password)

    def _close_relays_for_host_port(self, host: str, port: int) -> None:
        to_close: list[LocalSocksHttpRelay] = []
        h_low = host.lower()
        p_int = int(port)
        with self._relay_lock:
            keys = [k for k in self._relays if k[0].lower() == h_low and int(k[1]) == p_int]
            for k in keys:
                r = self._relays.pop(k, None)
                if r is not None:
                    to_close.append(r)
        with _GLOBAL_RELAY_LOCK:
            g_keys = [k for k in _GLOBAL_RELAYS if k[0].lower() == h_low and int(k[1]) == p_int]
            for k in g_keys:
                gr = _GLOBAL_RELAYS.pop(k, None)
                if gr is not None:
                    to_close.append(gr)
        for r in to_close:
            r.close()

    def _close_all_relays(self) -> None:
        with self._relay_lock:
            relays = list(self._relays.values())
            self._relays.clear()
        for r in relays:
            r.close()

    # ── Live Proxy Connectivity & Exit-IP Probing ──────────────────────

    def test_proxy(
        self,
        proxy_id: str,
        timeout: float = 8.0,
        probe_url: str = "https://api.ipify.org?format=json",
    ) -> dict[str, Any]:
        """Test a single proxy's connectivity, exit IP, and round-trip latency, persisting results."""
        pid = str(proxy_id or "").strip()
        target = next((p for p in self.db.list_proxies() if str(p["id"]) == pid), None)
        if target is None:
            raise KeyError(f"Proxy not found: {pid}")

        route = self._mint_route_spec(target)
        secrets = [s for s in (target["password"], route.password) if s]
        t0 = time.perf_counter()
        try:
            # Pass target_url="" so probe_url is ALWAYS tunneled through route.proxy_url (even in loopback tests)
            with make_http_client(
                proxy_url=route.proxy_url,
                target_url="",
                follow_redirects=True,
                timeout=httpx.Timeout(float(timeout), connect=min(float(timeout), 6.0)),
            ) as client:
                resp = client.get(probe_url, headers={"Accept": "application/json, text/plain;q=0.9"})
            latency_ms = max(1, int(round((time.perf_counter() - t0) * 1000)))
            if resp.status_code >= 400:
                raise RuntimeError(f"HTTP {resp.status_code}")

            exit_ip = ""
            try:
                payload = resp.json()
                if isinstance(payload, dict):
                    raw_ip = payload.get("ip") or payload.get("origin") or payload.get("query") or ""
                    exit_ip = str(raw_ip).split(",")[0].strip()[:64]
            except Exception:
                pass
            if not exit_ip:
                txt = resp.text.strip().splitlines()[0].strip() if resp.text else ""
                exit_ip = redact_proxy_secrets(txt, secrets)[:64]

            self.report_route_success(pid, exit_ip=exit_ip, latency_ms=latency_ms)
            updated = next((p for p in self.db.list_proxies() if str(p["id"]) == pid), target)
            return {
                "id": pid,
                "ok": True,
                "ip": exit_ip,
                "latency_ms": latency_ms,
                "error": "",
                "proxy": self._to_ui_proxy(updated),
            }
        except Exception as exc:
            err_msg = redact_proxy_secrets(str(exc) or exc.__class__.__name__, secrets)[:300]
            with self._lock:
                cur = next((p for p in self.db.list_proxies() if str(p["id"]) == pid), None)
                if cur is not None:
                    if bool(cur.get("enabled", True)):
                        self.report_route_failure(pid, err_msg)
                        cur = next((p for p in self.db.list_proxies() if str(p["id"]) == pid), cur)
                    else:
                        cur["last_error"] = err_msg
                        self.db.upsert_proxy(cur)
                        self._state_gen += 1
                    ui_p = self._to_ui_proxy(cur)
                else:
                    ui_p = self._to_ui_proxy(target)
            return {
                "id": pid,
                "ok": False,
                "ip": "",
                "latency_ms": None,
                "error": err_msg,
                "proxy": ui_p,
            }

    def test_all_proxies(
        self,
        timeout: float = 8.0,
        probe_url: str = "https://api.ipify.org?format=json",
        *,
        enabled_only: bool = True,
    ) -> list[dict[str, Any]]:
        """Probe all (or enabled) proxies concurrently with up to 6 worker threads."""
        proxies = self.db.list_proxies()
        targets = [p for p in proxies if not enabled_only or p.get("enabled", True)]
        if not targets:
            return []
        workers = min(6, len(targets))
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="aether-proxy-probe") as pool:
            futures = [pool.submit(self.test_proxy, str(p["id"]), timeout, probe_url) for p in targets]
            return [f.result() for f in futures]

    def get_summary(self, settings: AppSettings) -> dict[str, Any]:
        """Return compact proxy pool health summary for UI telemetry and settings."""
        now = time.time()
        all_rows = self.db.list_proxies()
        total = len(all_rows)
        enabled = 0
        healthy = 0
        quarantined = 0
        for r in all_rows:
            if not r.get("enabled", True):
                continue
            enabled += 1
            if self.get_quarantine_remaining(str(r["id"]), now=now) > 0.0:
                quarantined += 1
            else:
                healthy += 1
        return {
            "mode": str(getattr(settings, "proxy_mode", "off") or "off"),
            "total_proxies": total,
            "enabled_proxies": enabled,
            "healthy_proxies": healthy,
            "quarantined_proxies": quarantined,
        }

    def shutdown(self) -> None:
        """Close all managed LocalSocksHttpRelay instances cleanly."""
        self._close_all_relays()
        _shutdown_global_relays()
