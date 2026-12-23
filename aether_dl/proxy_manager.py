# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Proxy pool management, per-route quota failover, Tor stream isolation, and Chromium SOCKS5 relay."""

from __future__ import annotations

import atexit
import hashlib
import ipaddress
import os
import re
import selectors
import socket
import socketserver
import struct
import sys
import threading
import time
import uuid
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Callable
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

DUAL_STACK_DIRECT_IDS: tuple[str, str] = ("direct_ipv4", "direct_ipv6")
_RFC2606_NON_PUBLIC_SUFFIXES: tuple[str, ...] = (".test", ".example", ".invalid", ".localhost", ".local")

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
    "clash_local": {
        "label": "Clash / Mihomo (7890)",
        "scheme": "socks5h",
        "host": "127.0.0.1",
        "port": 7890,
        "username": "",
        "password": "",
        "tor_isolate": False,
        "priority": 7,
    },
    "v2ray_local": {
        "label": "v2rayN / Xray (10808)",
        "scheme": "socks5h",
        "host": "127.0.0.1",
        "port": 10808,
        "username": "",
        "password": "",
        "tor_isolate": False,
        "priority": 7,
    },
    "warp_local": {
        "label": "Cloudflare WARP Proxy (40000)",
        "scheme": "socks5h",
        "host": "127.0.0.1",
        "port": 40000,
        "username": "",
        "password": "",
        "tor_isolate": False,
        "priority": 5,
    },
}

_LOCAL_SOCKS5_DISCOVERY_PROBES: tuple[tuple[str, str, str, int, bool, int, float], ...] = (
    # (auto_id, label, host, port, tor_isolate, priority, timeout_s)
    ("auto_mullvad_1080", "[Auto] Mullvad WireGuard (1080)", "10.64.0.1", 1080, False, 8, 0.12),
    ("auto_v2ray_10808", "[Auto] v2rayN / Xray (10808)", "127.0.0.1", 10808, False, 7, 0.08),
    ("auto_clash_7890", "[Auto] Clash / Mihomo (7890)", "127.0.0.1", 7890, False, 7, 0.08),
    ("auto_clash_7891", "[Auto] Clash SOCKS5 (7891)", "127.0.0.1", 7891, False, 6, 0.08),
    ("auto_warp_40000", "[Auto] Cloudflare WARP Proxy (40000)", "127.0.0.1", 40000, False, 5, 0.08),
    ("auto_socks_1080", "[Auto] Local SOCKS5 (1080)", "127.0.0.1", 1080, False, 5, 0.08),
    ("auto_tor_9150", "[Auto] Tor Browser (9150)", "127.0.0.1", 9150, True, 2, 0.08),
    ("auto_tor_9050", "[Auto] Local Tor (9050)", "127.0.0.1", 9050, True, 1, 0.08),
)

_URL_AUTH_RE = re.compile(r"\b((?:https?|socks5h?|socks4a?|ftp)://)([^/\s]+)@", re.IGNORECASE)
_BARE_AUTH_RE = re.compile(r"(?<![A-Za-z0-9._:/-])([^/\s:@]+:[^/\s]+)@(?=[A-Za-z0-9.\[-])")
_COLON_FOUR_TUPLE_RE = re.compile(
    r"\b((?:\d{1,3}\.){3}\d{1,3}|(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}):(\d{2,5}):([^\s:]+):([^\s]+)"
)
_IPV6_COLON_FOUR_TUPLE_RE = re.compile(
    r"(\[[0-9a-fA-F:.]+\]):(\d{2,5}):([^\s:]+):([^\s]+)"
)
_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:apikey|api_key|token|key|access_token)=)([^&\s\"'<>]+)"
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
        if ip.is_loopback or ip.is_unspecified:
            return True
        mapped = getattr(ip, "ipv4_mapped", None)
        if mapped is not None and (mapped.is_loopback or mapped.is_unspecified):
            return True
    except ValueError:
        if re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+)){0,3}", h):
            try:
                packed = socket.inet_aton(h)
                if packed[0] == 127 or packed == b"\x00\x00\x00\x00":
                    return True
            except OSError:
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
    out = _IPV6_COLON_FOUR_TUPLE_RE.sub(r"\1:\2:[REDACTED]", out)
    out = _QUERY_SECRET_RE.sub(r"\1[REDACTED]", out)
    if extra_secrets:
        from .net_utils import redact_secret_tokens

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
        out = redact_secret_tokens(out, candidates)
    return out


@dataclass
class RouteSpec:
    """Resolved network route for HTTP engines, resolvers, yt-dlp, MEGA, and browser capture."""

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
    local_address: str = ""

    @classmethod
    def direct(cls) -> "RouteSpec":
        return cls(
            route_id="direct",
            label="",
            proxy_url=None,
            redacted_url="direct",
            is_direct=True,
        )

    @classmethod
    def direct_ipv4(cls, addr: str = "0.0.0.0") -> "RouteSpec":
        return cls(
            route_id="direct_ipv4",
            label="Direct (IPv4)",
            proxy_url=None,
            redacted_url="direct://0.0.0.0",
            is_direct=True,
            local_address=addr or "0.0.0.0",
        )

    @classmethod
    def direct_ipv6(cls, addr: str = "::") -> "RouteSpec":
        return cls(
            route_id="direct_ipv6",
            label="Direct (IPv6)",
            proxy_url=None,
            redacted_url="direct://[::]",
            is_direct=True,
            local_address=addr or "::",
        )


def _is_usable_global_ipv6(addr_str: str) -> bool:
    """Return True if `addr_str` is a routable global unicast IPv6 address (excluding loopback, link-local, ULA, 6to4, Teredo)."""
    clean = str(addr_str or "").strip().strip("[]").split("%", 1)[0]
    if not clean:
        return False
    try:
        ip = ipaddress.IPv6Address(clean)
    except ValueError:
        return False
    if (
        ip.is_loopback
        or ip.is_link_local
        or ip.is_unspecified
        or ip.is_multicast
        or ip.is_private
        or ip.ipv4_mapped is not None
        or ip.sixtofour is not None
        or ip.teredo is not None
    ):
        return False
    return bool(ip.is_global)


def _is_mullvad_tunnel_active(target_ip: str = "10.64.0.1") -> bool:
    """Verify that `target_ip` routes through a WireGuard/Mullvad tunnel interface before probing RFC 1918 space."""
    if sys.platform.startswith("linux"):
        try:
            target_int = struct.unpack("=I", ipaddress.IPv4Address(target_ip).packed)[0]
        except ValueError:
            return False
        best_prefix = -1
        best_metric = 1 << 30
        best_iface = ""
        try:
            with open("/proc/net/route", "r", encoding="utf-8", errors="ignore") as fh:
                next(fh, None)
                for line in fh:
                    fields = line.split()
                    if len(fields) < 8:
                        continue
                    try:
                        flags = int(fields[3], 16)
                        if not (flags & 0x1):  # RTF_UP
                            continue
                        dest = int(fields[1], 16)
                        mask = int(fields[7], 16)
                        metric = int(fields[6])
                    except ValueError:
                        continue
                    if (target_int & mask) == (dest & mask):
                        prefix_len = mask.bit_count()
                        if prefix_len > best_prefix or (prefix_len == best_prefix and metric < best_metric):
                            best_prefix = prefix_len
                            best_metric = metric
                            best_iface = fields[0].strip()
        except OSError:
            return False
        if not best_iface:
            return False
        if best_iface.lower().startswith(("wg", "mullvad")):
            return True
        try:
            with open(f"/sys/class/net/{best_iface}/type", "r", encoding="utf-8", errors="ignore") as tf:
                if tf.read().strip() == "65534":  # ARPHRD_NONE (WireGuard / tunnel)
                    return True
        except OSError:
            pass
        return False

    if sys.platform == "win32" or os.name == "nt":
        try:
            import ctypes

            windll = getattr(ctypes, "windll", None)
            iphlpapi = getattr(windll, "iphlpapi", None) if windll is not None else None
            get_best_if = getattr(iphlpapi, "GetBestInterface", None)
            if callable(get_best_if):
                get_best_if.argtypes = [ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)]
                get_best_if.restype = ctypes.c_uint32
                dest_addr = struct.unpack("=I", socket.inet_aton("10.64.0.1"))[0]
                if_idx = ctypes.c_uint32(0)
                if int(get_best_if(dest_addr, ctypes.byref(if_idx))) == 0 and int(if_idx.value) > 0:
                    idx_to_luid = getattr(iphlpapi, "ConvertInterfaceIndexToLuid", None)
                    luid_to_alias = getattr(iphlpapi, "ConvertInterfaceLuidToAlias", None)
                    if callable(idx_to_luid) and callable(luid_to_alias):
                        luid = ctypes.c_uint64(0)
                        idx_to_luid.argtypes = [ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint64)]
                        idx_to_luid.restype = ctypes.c_uint32
                        luid_to_alias.argtypes = [ctypes.POINTER(ctypes.c_uint64), ctypes.c_wchar_p, ctypes.c_size_t]
                        luid_to_alias.restype = ctypes.c_uint32
                        if int(idx_to_luid(if_idx.value, ctypes.byref(luid))) == 0:
                            alias_buf = ctypes.create_unicode_buffer(257)
                            if int(luid_to_alias(ctypes.byref(luid), alias_buf, len(alias_buf))) == 0:
                                low_alias = str(alias_buf.value or "").strip().lower()
                                return low_alias.startswith(("mullvad", "wg"))
        except Exception:
            pass
        try:
            import psutil  # type: ignore[import-not-found]

            stats = psutil.net_if_stats()
            for if_name, st in stats.items():
                if not getattr(st, "isup", False):
                    continue
                low_if = str(if_name or "").strip().lower()
                if low_if.startswith("mullvad"):
                    return True
        except Exception:
            pass
        return False

    return False


def _probe_socks5_noauth_handshake(host: str, port: int, timeout: float = 0.08) -> int | None:
    """Perform a non-destructive RFC 1928 SOCKS5 greeting (`0x05 0x01 0x00 -> 0x05 0x00`).
    Returns round-trip latency in ms if a genuine unauthenticated SOCKS5 listener responds; otherwise None."""
    t0 = time.perf_counter()
    eff_to = max(0.02, float(timeout))
    sock: socket.socket | None = None
    try:
        sock = socket.create_connection((host, int(port)), timeout=eff_to)
        sock.settimeout(eff_to)
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        sock.sendall(b"\x05\x01\x00")
        resp = bytearray()
        while len(resp) < 2:
            chunk = sock.recv(2 - len(resp))
            if not chunk:
                return None
            resp.extend(chunk)
        if resp[0] == 0x05 and resp[1] == 0x00:
            return max(1, int(round((time.perf_counter() - t0) * 1000)))
        return None
    except OSError:
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _probe_tcp_reachable(host: str, port: int, timeout: float = 0.10) -> int | None:
    """Verify TCP reachability of an OS-configured system proxy endpoint, returning latency in ms or None."""
    t0 = time.perf_counter()
    eff_to = max(0.02, float(timeout))
    sock: socket.socket | None = None
    try:
        sock = socket.create_connection((host, int(port)), timeout=eff_to)
        return max(1, int(round((time.perf_counter() - t0) * 1000)))
    except OSError:
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _parse_wininet_proxy_server(raw_server: str) -> list[dict[str, Any]]:
    """Parse Windows WinINET `ProxyServer` value (`host:port`, `scheme://host:port`, or `http=...;https=...;socks=...`)."""
    txt = str(raw_server or "").strip()
    if not txt:
        return []
    candidates: list[tuple[str, str]] = []
    if "=" in txt and "://" not in txt.split("=", 1)[0]:
        mapping: dict[str, str] = {}
        for part in re.split(r"[;\s]+", txt):
            if "=" not in part:
                continue
            k, v = part.split("=", 1)
            k_low = k.strip().lower()
            v_clean = v.strip()
            if k_low and v_clean:
                mapping[k_low] = v_clean
        # Prefer socks first (remote DNS), then https, then http
        for key, default_scheme in (("socks", "socks5h"), ("socks5", "socks5h"), ("https", "http"), ("http", "http")):
            if key in mapping:
                candidates.append((default_scheme, mapping[key]))
    else:
        candidates.append(("http", txt))

    parsed_list: list[dict[str, Any]] = []
    seen_hp: set[tuple[str, str, int]] = set()
    for def_scheme, spec_val in candidates:
        line = spec_val if "://" in spec_val else f"{def_scheme}://{spec_val}"
        item = parse_proxy_line(line)
        if item is None:
            continue
        norm_s = "socks5h" if item["scheme"].lower() == "socks5" else item["scheme"].lower()
        key = (norm_s, item["host"].lower(), int(item["port"]))
        if key in seen_hp:
            continue
        seen_hp.add(key)
        item["scheme"] = norm_s
        parsed_list.append(item)
    return parsed_list


def _detect_os_system_proxies() -> list[dict[str, Any]]:
    """Inspect active OS system proxy configurations (environment variables, Windows WinINET Registry, GNOME Gio)."""
    found: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int, str]] = set()

    def _add_candidate(item: dict[str, Any] | None, source_label: str) -> None:
        if item is None:
            return
        norm_s = "socks5h" if str(item["scheme"]).lower() == "socks5" else str(item["scheme"]).lower()
        host = str(item["host"]).lower()
        port = int(item["port"] or 0)
        user = str(item.get("username") or "")
        if norm_s not in SUPPORTED_PROXY_SCHEMES or not host or port <= 0:
            return
        dkey = (norm_s, host, port, user)
        if dkey in seen:
            return
        seen.add(dkey)
        digest = hashlib.sha1(f"{norm_s}://{user}@{host}:{port}".encode("utf-8")).hexdigest()[:8]
        entry = dict(item)
        entry["id"] = f"auto_sys_{digest}"
        entry["scheme"] = norm_s
        entry["label"] = f"[Auto] {source_label} ({_format_host_for_url(host)}:{port})"
        entry["priority"] = 6
        found.append(entry)

    # 1. Process Environment Variables (ALL_PROXY, HTTPS_PROXY, HTTP_PROXY)
    for env_name in ("ALL_PROXY", "all_proxy", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
        raw_env = (os.environ.get(env_name) or "").strip()
        if raw_env:
            _add_candidate(parse_proxy_line(raw_env), "System Env Proxy")

    # 2. Windows WinINET Registry (`HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`)
    if os.name == "nt" or sys.platform == "win32":
        try:
            import winreg  # type: ignore[import-not-found]

            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            ) as key:
                enabled_val, _ = winreg.QueryValueEx(key, "ProxyEnable")
                if int(enabled_val or 0) == 1:
                    srv_val, _ = winreg.QueryValueEx(key, "ProxyServer")
                    for win_item in _parse_wininet_proxy_server(str(srv_val or "")):
                        _add_candidate(win_item, "Windows System Proxy")
        except Exception:
            pass
    else:
        # 3. Linux GNOME Desktop Proxy via Gio.Settings (zero subprocess spawn overhead)
        try:
            import gi

            gi.require_version("Gio", "2.0")
            from gi.repository import Gio

            src = Gio.SettingsSchemaSource.get_default()
            if src is not None and src.lookup("org.gnome.system.proxy", True) is not None:
                g_proxy = Gio.Settings.new("org.gnome.system.proxy")
                if str(g_proxy.get_string("mode") or "").lower() == "manual":
                    for child_schema, scheme_name, lbl in (
                        ("org.gnome.system.proxy.socks", "socks5h", "System SOCKS Proxy"),
                        ("org.gnome.system.proxy.https", "http", "System HTTPS Proxy"),
                        ("org.gnome.system.proxy.http", "http", "System HTTP Proxy"),
                    ):
                        if src.lookup(child_schema, True) is None:
                            continue
                        sub = Gio.Settings.new(child_schema)
                        gh = str(sub.get_string("host") or "").strip()
                        gp = int(sub.get_int("port") or 0)
                        if gh and 1 <= gp <= 65535:
                            _add_candidate(parse_proxy_line(f"{scheme_name}://{_format_host_for_url(gh)}:{gp}"), lbl)
        except Exception:
            pass

    return found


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


def _validate_proxy_host(raw: Any) -> str:
    """Validate a bare proxy host (hostname, IPv4 or IPv6) for in-place edits, raising ValueError when invalid."""
    nh = str(raw or "").strip()
    if nh.startswith("[") and nh.endswith("]"):
        nh = nh[1:-1].strip()
    if not nh or "@" in nh or "[" in nh or "]" in nh:
        raise ValueError("Invalid proxy host")
    hp = _parse_host_port(f"[{nh}]:1" if ":" in nh else f"{nh}:1")
    if hp is None:
        raise ValueError("Invalid proxy host (use a bare hostname or IP address without port, path or credentials)")
    return hp[0]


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

        def _is_valid_authority_prefix(prefix: str) -> bool:
            if "@" in prefix:
                _u, _after_at = prefix.rsplit("@", 1)
                _hp_cand = _after_at.split("/", 1)[0].strip()
                return _parse_host_port(_hp_cand) is not None
            _hp_cand = prefix.split("/", 1)[0].strip()
            return _parse_host_port(_hp_cand) is not None

        def _has_standard_userinfo_authority(spec: str) -> bool:
            if "@" not in spec:
                return False
            cand = spec
            s_end = len(cand)
            while True:
                h_pos = cand.rfind("#", 0, s_end)
                if h_pos < 0:
                    break
                pref = cand[:h_pos].strip()
                if _is_valid_authority_prefix(pref):
                    cand = pref
                    break
                s_end = h_pos
            if "@" not in cand:
                return False
            _u, after_at = cand.rsplit("@", 1)
            return _parse_host_port(after_at.split("/", 1)[0].strip()) is not None

        # Test standard userinfo@authority BEFORE non-standard host:port:user:pass fallback so passwords
        # containing `:digits:text:` before `@` (e.g. socks5://user:1234:pass:word@1.2.3.4:1080) parse cleanly.
        use_standard_url = _has_standard_userinfo_authority(rest)
        m_v6_4 = (
            re.match(r"^\[([^\]]+)\]:(\d+):([^:]*):(.*)$", rest)
            if (not use_standard_url and rest.startswith("["))
            else None
        )
        m_v4_4 = (
            re.match(r"^([^:@/#]+):(\d+):([^:@/#]*):(.*)$", rest)
            if (not use_standard_url and not rest.startswith("[") and rest.count(":") >= 3)
            else None
        )
        if m_v6_4 is not None:
            hp = _parse_host_port(f"[{m_v6_4.group(1)}]:{m_v6_4.group(2)}")
            if hp is None:
                return None
            host, port = hp
            username = m_v6_4.group(3)
            password = m_v6_4.group(4)
        elif m_v4_4 is not None:
            hp = _parse_host_port(f"{m_v4_4.group(1)}:{m_v4_4.group(2)}")
            if hp is None:
                return None
            host, port = hp
            username = m_v4_4.group(3)
            password = m_v4_4.group(4)
        else:
            # Strip trailing #fragment ONLY when the prefix before '#' is already a valid authority[/path]
            # so literal '#' inside passwords (socks5://user:p#ss@host:port) is preserved while '@' inside
            # fragments (http://host:port#tag@office) is never misparsed as userinfo@hostport.
            search_end = len(rest)
            while True:
                h_idx = rest.rfind("#", 0, search_end)
                if h_idx < 0:
                    break
                cand_prefix = rest[:h_idx].strip()
                if _is_valid_authority_prefix(cand_prefix):
                    frag = rest[h_idx + 1 :]
                    rest = cand_prefix
                    if not custom_label and frag.strip():
                        custom_label = frag.strip()
                    break
                search_end = h_idx

            if "@" in rest:
                userinfo, hostport = rest.rsplit("@", 1)
                if "/" in hostport:
                    hostport = hostport.split("/", 1)[0]
                hp = _parse_host_port(hostport.strip())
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
                authority = rest.split("/", 1)[0].strip()
                hp = _parse_host_port(authority)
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
    """Full-duplex non-blocking bidirectional relay using per-direction write buffers (no cross-direction deadlock)."""
    sock_a.setblocking(False)
    sock_b.setblocking(False)

    high_water = 512 * 1024
    pending: dict[socket.socket, bytearray] = {sock_a: bytearray(), sock_b: bytearray()}
    eof: dict[socket.socket, bool] = {sock_a: False, sock_b: False}
    wr_shut: dict[socket.socket, bool] = {sock_a: False, sock_b: False}
    peer_of: dict[socket.socket, socket.socket] = {sock_a: sock_b, sock_b: sock_a}
    registered_mask: dict[socket.socket, int] = {sock_a: 0, sock_b: 0}
    eff_idle = max(0.5, float(idle_timeout))

    def _finish_wr_if_ready(dst: socket.socket, src: socket.socket) -> bool:
        """Shutdown dst write-side once src reached EOF and pending[dst] drained; return True if done early."""
        if eof[src] and not pending[dst] and not wr_shut[dst]:
            wr_shut[dst] = True
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            if stop_on_b_eof and src is sock_b:
                return True
        return False

    with selectors.DefaultSelector() as sel:
        while True:
            any_interest = False
            for s in (sock_a, sock_b):
                other = peer_of[s]
                want = 0
                if not eof[s] and len(pending[other]) < high_water and not wr_shut[other]:
                    want |= selectors.EVENT_READ
                if pending[s] and not wr_shut[s]:
                    want |= selectors.EVENT_WRITE
                if want:
                    any_interest = True
                cur = registered_mask[s]
                if want != cur:
                    try:
                        if cur == 0 and want != 0:
                            sel.register(s, want)
                        elif cur != 0 and want == 0:
                            sel.unregister(s)
                        elif want != 0:
                            sel.modify(s, want)
                        registered_mask[s] = want
                    except (KeyError, ValueError, OSError):
                        return
            if not any_interest:
                return

            try:
                events = sel.select(timeout=eff_idle)
            except (OSError, ValueError):
                return
            if not events:
                return

            for key, mask in events:
                s = key.fileobj
                if not isinstance(s, socket.socket) or s not in peer_of:
                    continue
                other = peer_of[s]

                if mask & selectors.EVENT_WRITE:
                    buf = pending[s]
                    if buf and not wr_shut[s]:
                        try:
                            n = s.send(buf)
                            if n <= 0:
                                return
                            del buf[:n]
                        except BlockingIOError:
                            pass
                        except OSError:
                            return
                    if _finish_wr_if_ready(s, other):
                        return

                if mask & selectors.EVENT_READ:
                    try:
                        data = s.recv(262144)
                    except BlockingIOError:
                        continue
                    except OSError:
                        return
                    if not data:
                        eof[s] = True
                        if _finish_wr_if_ready(other, s):
                            return
                        continue
                    dst_buf = pending[other]
                    if not dst_buf and not wr_shut[other]:
                        try:
                            n = other.send(data)
                            if n <= 0:
                                return
                            if n < len(data):
                                dst_buf.extend(data[n:])
                        except BlockingIOError:
                            dst_buf.extend(data)
                        except OSError:
                            return
                    else:
                        dst_buf.extend(data)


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

                if _is_loopback_host(t_host) and int(t_port) == self.port:
                    client_sock.sendall(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
                    return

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
            if _is_loopback_host(t_host) and int(t_port) == self.port:
                client_sock.sendall(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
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
        except (OSError, ValueError):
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
    socks_host_norm = str(socks_host or "").strip().lower()
    key = (socks_host_norm, int(socks_port), username, password, bool(remote_dns))
    to_close: list[LocalSocksHttpRelay] = []
    now_mono = time.monotonic()
    with lk:
        stale_keys = [
            k
            for k, r in reg.items()
            if k != key and r.active_connections == 0 and (now_mono - r.last_used_mono) > 600.0
        ]
        for sk in stale_keys:
            ev_s = reg.pop(sk, None)
            if ev_s is not None:
                to_close.append(ev_s)
        existing = reg.get(key)
        if existing is not None and not existing.is_closed:
            existing.last_used_mono = now_mono
            relay = existing
        else:
            relay = LocalSocksHttpRelay(
                socks_host_norm,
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


def ensure_chromium_proxy_endpoint(
    route: RouteSpec,
    *,
    registry: dict[tuple[str, int, str, str, bool], LocalSocksHttpRelay] | None = None,
    lock: threading.Lock | None = None,
) -> tuple[str, str, str]:
    """Return (proxy_server_arg, auth_user, auth_pass) suitable for Chromium --proxy-server.

    Chromium natively handles HTTP/HTTPS proxies (with CDP Fetch.authRequired credentials) but neither
    authenticates RFC 1929 SOCKS5 nor keeps DNS remote for socks5:// proxies, so every SOCKS5 route is
    served through an on-demand 127.0.0.1 HTTP CONNECT relay.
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
    if not scheme or not host or port <= 0:
        return ("", "", "")

    if scheme in ("socks5", "socks5h"):
        # Always tunnel SOCKS5 through the local HTTP CONNECT relay (authenticated or not): Chromium's native
        # socks5:// support resolves hostnames via local OS DNS, leaking lookups outside the proxy.
        relay_kwargs: dict[str, Any] = {
            "socks_host": host,
            "socks_port": port,
            "username": username,
            "password": password,
            "remote_dns": True,
        }
        if registry is not None:
            relay_kwargs["registry"] = registry
        if lock is not None:
            relay_kwargs["lock"] = lock
        relay = _acquire_socks_http_relay(**relay_kwargs)
        return (relay.proxy_url, "", "")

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
        self._ds_lock = threading.Lock()
        self._local_ip_cache: tuple[float, dict[str, Any]] | None = None
        self._target_ds_cache: dict[str, tuple[float, tuple[str, ...]]] = {}
        self._on_change_cb: Callable[[], None] | None = None

    def set_on_change(self, cb: Callable[[], None] | None) -> None:
        """Register an optional listener notified outside `_lock` when proxy health/quarantine state mutates."""
        self._on_change_cb = cb

    def _notify_state_change(self) -> None:
        cb = self._on_change_cb
        if callable(cb):
            try:
                cb()
            except Exception:
                pass

    def is_always_proxy_required(
        self,
        settings: AppSettings,
        *,
        url: str = "",
        host_key: str = "",
    ) -> bool:
        """Return True if `always_proxy` mode strictly requires proxying `url` (fail-closed for non-proxied protocols)."""
        mode = str(getattr(settings, "proxy_mode", "off") or "off").strip().lower()
        if mode != "always_proxy":
            return False
        if url and is_loopback_url(url):
            return False
        raw_filter = str(getattr(settings, "proxy_hosts_filter", "") or "").strip()
        if raw_filter and not self._matches_hosts_filter(raw_filter, host_key, url):
            return False
        return True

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
            "auto_discovered": pid.startswith("auto_"),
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
                    cur_id = str(cur.get("id") or "")
                    if cur_id.startswith("auto_"):
                        # Promote ephemeral auto-discovered listener into a permanent user-saved proxy
                        item["created_at"] = now + (idx * 0.0001)
                        item["last_ip"] = cur.get("last_ip") or ""
                        item["last_latency_ms"] = cur.get("last_latency_ms")
                        item["last_ok_at"] = float(cur.get("last_ok_at") or 0.0)
                        self.db.delete_proxy(cur_id)
                        self._failure_counts.pop(cur_id, None)
                        self._quarantined_until.pop(cur_id, None)
                        self._last_used_mono.pop(cur_id, None)
                        if hasattr(self.quotas, "clear_route_cooldowns"):
                            self.quotas.clear_route_cooldowns(cur_id)
                        self.db.upsert_proxy(item)
                        existing[dkey] = item
                        self._state_gen += 1
                        added_or_matched.append(self._to_ui_proxy(item, now=now))
                        continue
                    added_or_matched.append(self._to_ui_proxy(cur, now=now))
                    continue
                # Also prune any cross-scheme auto_* row sharing the exact same (host, port) (e.g. mixed HTTP/SOCKS5)
                item_hp = (str(item["host"]).lower(), int(item["port"]))
                for ex_k, ex_row in list(existing.items()):
                    ex_id = str(ex_row.get("id") or "")
                    if ex_id.startswith("auto_") and (str(ex_row["host"]).lower(), int(ex_row["port"])) == item_hp:
                        self.db.delete_proxy(ex_id)
                        self._failure_counts.pop(ex_id, None)
                        self._quarantined_until.pop(ex_id, None)
                        self._last_used_mono.pop(ex_id, None)
                        if hasattr(self.quotas, "clear_route_cooldowns"):
                            self.quotas.clear_route_cooldowns(ex_id)
                        existing.pop(ex_k, None)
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
        q_cleared = False
        result: dict[str, Any] | None = None
        with self._lock:
            for cur in self.db.list_proxies():
                cur_id = str(cur["id"])
                cur_s = "socks5h" if cur["scheme"].lower() == "socks5" else cur["scheme"].lower()
                same_hp = cur["host"].lower() == spec["host"].lower() and int(cur["port"]) == int(spec["port"])
                if (
                    same_hp
                    and not cur["username"]
                    and not cur["password"]
                    and (cur_s == spec["scheme"] or cur_id.startswith("auto_"))
                ):
                    if cur_id.startswith("auto_"):
                        # Promote auto-discovered row into a permanent preset entry so stopping the daemon won't delete it
                        promoted = dict(cur)
                        promoted["id"] = uuid.uuid4().hex[:12]
                        promoted["label"] = spec["label"]
                        promoted["scheme"] = spec["scheme"]
                        promoted["enabled"] = True
                        promoted["tor_isolate"] = bool(spec["tor_isolate"])
                        promoted["priority"] = int(spec.get("priority", 0))
                        promoted["last_error"] = ""
                        self.db.delete_proxy(cur_id)
                        self._failure_counts.pop(cur_id, None)
                        self._quarantined_until.pop(cur_id, None)
                        self._last_used_mono.pop(cur_id, None)
                        if hasattr(self.quotas, "clear_route_cooldowns"):
                            self.quotas.clear_route_cooldowns(cur_id)
                        self.db.upsert_proxy(promoted)
                        self._state_gen += 1
                        return self._to_ui_proxy(promoted)
                    if not cur["enabled"] or bool(cur["tor_isolate"]) != bool(spec["tor_isolate"]) or cur.get("last_error"):
                        cur["enabled"] = True
                        cur["tor_isolate"] = bool(spec["tor_isolate"])
                        cur["last_error"] = ""
                        self.db.upsert_proxy(cur)
                        self._state_gen += 1
                    q_cleared = self._clear_quarantine_locked(cur_id)
                    result = self._to_ui_proxy(cur)
                    break

            if result is None:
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
                result = self._to_ui_proxy(entry)
        if q_cleared:
            self._notify_state_change()
        return result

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
                nh = _validate_proxy_host(patch["host"])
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
                new_ti = bool(patch["tor_isolate"])
                if new_ti != bool(target.get("tor_isolate", False)):
                    target["tor_isolate"] = new_ti
                    endpoint_changed = True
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

            q_cleared = False
            if endpoint_changed or enabled_turned_on:
                q_cleared = self._clear_quarantine_locked(pid)
            relay_endpoints_to_close: list[tuple[str, int]] = []
            if endpoint_changed or not target["enabled"]:
                relay_endpoints_to_close.append((old_host, old_port))
                if (target["host"], int(target["port"])) != (old_host, old_port):
                    relay_endpoints_to_close.append((str(target["host"]), int(target["port"])))

            self.db.upsert_proxy(target)
            self._state_gen += 1
            ui_proxy = self._to_ui_proxy(target)
        # Relay teardown joins threads (up to ~2s each): never do it while holding the pool lock
        for rh, rp in relay_endpoints_to_close:
            self._close_relays_for_host_port(rh, rp, force_close_all=endpoint_changed)
        if q_cleared:
            self._notify_state_change()
        return ui_proxy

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

    def _clear_quarantine_locked(self, proxy_id: str | None = None) -> bool:
        """Clear failure/quarantine state while caller holds `self._lock`; returns whether state changed."""
        changed = False
        if proxy_id is None:
            if self._failure_counts or self._quarantined_until:
                self._state_gen += 1
                changed = True
            self._failure_counts.clear()
            self._quarantined_until.clear()
        else:
            pid = base_proxy_id(proxy_id)
            had_f = self._failure_counts.pop(pid, None) is not None
            had_q = self._quarantined_until.pop(pid, None) is not None
            if had_f or had_q:
                self._state_gen += 1
                changed = True
        return changed

    def clear_quarantine(self, proxy_id: str | None = None) -> None:
        with self._lock:
            changed = self._clear_quarantine_locked(proxy_id)
        if changed:
            self._notify_state_change()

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
        self._notify_state_change()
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
        changed = False
        with self._lock:
            had_f = self._failure_counts.pop(pid, None) is not None
            had_q = self._quarantined_until.pop(pid, None) is not None
            if had_f or had_q:
                self._state_gen += 1
                changed = True
            target = next((p for p in self.db.list_proxies() if str(p["id"]) == pid), None)
            if target is not None:
                if target.get("last_error") or exit_ip or latency_ms is not None:
                    self._state_gen += 1
                    changed = True
                target["last_ok_at"] = now
                target["last_error"] = ""
                if exit_ip:
                    target["last_ip"] = str(exit_ip)[:64]
                if latency_ms is not None:
                    target["last_latency_ms"] = max(1, int(latency_ms))
                self.db.upsert_proxy(target)
        if changed:
            self._notify_state_change()

    def redact_error(self, text: str) -> str:
        """Redact any configured proxy credentials from an error message."""
        if not text:
            return ""
        secrets = [str(p["password"]) for p in self.db.list_proxies() if p.get("password")]
        return redact_proxy_secrets(text, secrets)

    # ── Dual-Stack Direct Failover & Local VPN / Proxy Auto-Discovery ──

    def detect_local_ip_families(self, *, force_refresh: bool = False) -> dict[str, Any]:
        """Detect routable local IPv4 and global unicast IPv6 connectivity via zero-packet kernel UDP route lookup."""
        now_mono = time.monotonic()
        with self._ds_lock:
            if not force_refresh and self._local_ip_cache is not None and (now_mono - self._local_ip_cache[0]) < 60.0:
                return dict(self._local_ip_cache[1])

        ipv4_addr = ""
        ipv6_addr = ""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s4:
                s4.connect(("1.1.1.1", 80))
                cand4 = str(s4.getsockname()[0] or "").strip()
                ip4 = ipaddress.IPv4Address(cand4)
                if not ip4.is_loopback and not ip4.is_unspecified and not ip4.is_link_local:
                    ipv4_addr = cand4
        except OSError:
            ipv4_addr = ""
        except ValueError:
            ipv4_addr = ""

        if hasattr(socket, "AF_INET6"):
            try:
                with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s6:
                    s6.connect(("2606:4700:4700::1111", 80))
                    cand6 = str(s6.getsockname()[0] or "").strip()
                    if _is_usable_global_ipv6(cand6):
                        ipv6_addr = cand6.split("%", 1)[0]
            except OSError:
                ipv6_addr = ""

        info = {
            "has_ipv4": bool(ipv4_addr),
            "has_ipv6": bool(ipv6_addr),
            "dual_stack": bool(ipv4_addr and ipv6_addr),
            "ipv4": ipv4_addr,
            "ipv6": ipv6_addr,
        }
        with self._ds_lock:
            self._local_ip_cache = (time.monotonic(), info)
        return dict(info)

    def invalidate_local_ip_cache(self) -> None:
        """Clear cached local IPv4/IPv6 detection (e.g. after router/VPN reconnect)."""
        with self._ds_lock:
            self._local_ip_cache = None

    def resolve_target_dual_stack_order(
        self,
        url: str,
        host_key: str = "",
        *,
        allow_dns_lookup: bool = True,
    ) -> tuple[str, ...]:
        """Return ordered alternate direct route IDs (`('direct_ipv6', 'direct_ipv4')` or reversed)
        ONLY when the target origin resolves to both public IPv4 and global IPv6 addresses."""
        clean_url = str(url or "").strip()
        if not clean_url or is_loopback_url(clean_url):
            return ()
        eff_hk = (host_key or host_key_from_url(clean_url) or "").strip().lower()
        try:
            parsed = urlparse(clean_url)
            raw_host = (parsed.hostname or "").strip().lower().rstrip(".")
        except ValueError:
            return ()
        if not raw_host:
            return ()
        if raw_host == "localhost" or any(raw_host.endswith(suf) for suf in _RFC2606_NON_PUBLIC_SUFFIXES):
            return ()
        try:
            ip_lit = ipaddress.ip_address(raw_host.strip("[]"))
            # An IP-literal URL pins a single IP family already, so dual-stack switching cannot reach it
            if ip_lit:
                return ()
        except ValueError:
            pass

        probe_host = "g.api.mega.co.nz" if (eff_hk == "mega" and raw_host in ("mega.nz", "mega.co.nz", "mega.io")) else raw_host
        now_mono = time.monotonic()
        with self._ds_lock:
            cached = self._target_ds_cache.get(probe_host)
            if cached is not None and ((now_mono - cached[0]) < 300.0 or not allow_dns_lookup):
                return cached[1]
        if not allow_dns_lookup:
            return ()

        order: tuple[str, ...] = ()
        try:
            infos = socket.getaddrinfo(probe_host, 443, socket.AF_UNSPEC, socket.SOCK_STREAM)
            has_v4 = False
            has_v6 = False
            first_fam: int | None = None
            for fam, _stype, _proto, _canon, sockaddr in infos:
                addr = str(sockaddr[0] or "")
                if fam == socket.AF_INET:
                    try:
                        ip4 = ipaddress.IPv4Address(addr)
                        if not ip4.is_loopback and not ip4.is_unspecified:
                            has_v4 = True
                            if first_fam is None:
                                first_fam = socket.AF_INET
                    except ValueError:
                        pass
                elif hasattr(socket, "AF_INET6") and fam == socket.AF_INET6:
                    if _is_usable_global_ipv6(addr):
                        has_v6 = True
                        if first_fam is None:
                            first_fam = socket.AF_INET6
            if has_v4 and has_v6:
                if hasattr(socket, "AF_INET6") and first_fam == socket.AF_INET6:
                    # OS defaulted to IPv6 on plain 'direct', so only the alternate IPv4 family is a distinct route
                    order = ("direct_ipv4",)
                else:
                    order = ("direct_ipv6",)
        except OSError:
            order = ()

        with self._ds_lock:
            if len(self._target_ds_cache) >= 256:
                self._target_ds_cache.pop(next(iter(self._target_ds_cache)), None)
            self._target_ds_cache[probe_host] = (time.monotonic(), order)
        return order

    @staticmethod
    def _mint_dual_stack_route(route_id: str) -> RouteSpec:
        if route_id == "direct_ipv4":
            return RouteSpec.direct_ipv4()
        if route_id == "direct_ipv6":
            return RouteSpec.direct_ipv6()
        return RouteSpec.direct()

    def _dual_stack_route_ids(
        self,
        settings: AppSettings,
        eff_hk: str,
        url: str,
        *,
        target_url: str = "",
        now: float | None = None,
        allow_dns_lookup: bool = True,
    ) -> list[str]:
        if not bool(getattr(settings, "dual_stack_failover", True)):
            return []
        ds_url = str(target_url or url or "").strip()
        if not ds_url or is_loopback_url(ds_url) or (url and is_loopback_url(url)):
            return []
        if not is_ip_scoped_quota_host(eff_hk, url):
            return []
        mode = str(getattr(settings, "proxy_mode", "off") or "off").strip().lower()
        if mode in ("auto_rotate", "always_proxy") and not self._matches_hosts_filter(
            getattr(settings, "proxy_hosts_filter", ""), eff_hk, url
        ):
            return []
        fam_info = self.detect_local_ip_families()
        if not fam_info.get("dual_stack"):
            return []
        order = self.resolve_target_dual_stack_order(ds_url, eff_hk, allow_dns_lookup=allow_dns_lookup)
        if not order:
            return []
        ts = time.time() if now is None else now
        return [rid for rid in order if self.get_quarantine_remaining(rid, now=ts) <= 0.0]

    def discover_local_proxies(self, *, timeout: float = 0.10) -> list[dict[str, Any]]:
        """Passively detect active local VPN/SOCKS5 listeners (verified via RFC 1928 handshake) and OS system proxies."""
        now = time.time()
        discovered: list[dict[str, Any]] = []

        def _check_socks_spec(spec: tuple[str, str, str, int, bool, int, float]) -> dict[str, Any] | None:
            auto_id, label, host, port, tor_iso, prio, spec_to = spec
            if host == "10.64.0.1" and not _is_mullvad_tunnel_active():
                return None
            eff_to = min(max(0.02, float(timeout)), spec_to) if timeout < spec_to else spec_to
            lat_ms = _probe_socks5_noauth_handshake(host, port, timeout=eff_to)
            if lat_ms is None:
                return None
            return {
                "id": auto_id,
                "label": label,
                "scheme": "socks5h",
                "host": host,
                "port": int(port),
                "username": "",
                "password": "",
                "enabled": True,
                "tor_isolate": bool(tor_iso),
                "priority": int(prio),
                "last_ip": "",
                "last_latency_ms": lat_ms,
                "last_ok_at": now,
                "last_error": "",
                "created_at": now,
            }

        os_candidates = _detect_os_system_proxies()

        def _check_os_spec(item: dict[str, Any]) -> dict[str, Any] | None:
            scheme = str(item.get("scheme") or "http").lower()
            host = str(item.get("host") or "")
            port = int(item.get("port") or 0)
            has_auth = bool(item.get("username") or item.get("password"))
            eff_to = max(0.05, float(timeout)) if _is_loopback_host(host) else max(0.50, float(timeout))
            if scheme in ("socks5", "socks5h") and not has_auth:
                lat_ms = _probe_socks5_noauth_handshake(host, port, timeout=eff_to)
            else:
                lat_ms = _probe_tcp_reachable(host, port, timeout=eff_to)
            if lat_ms is None:
                return None
            out = dict(item)
            out["last_latency_ms"] = lat_ms
            out["last_ok_at"] = now
            out["last_error"] = ""
            out["created_at"] = now
            return out

        total_tasks = len(_LOCAL_SOCKS5_DISCOVERY_PROBES) + len(os_candidates)
        if total_tasks == 0:
            return []
        with ThreadPoolExecutor(max_workers=min(8, total_tasks), thread_name_prefix="aether-local-proxy") as pool:
            socks_futs = [pool.submit(_check_socks_spec, sp) for sp in _LOCAL_SOCKS5_DISCOVERY_PROBES]
            os_futs = [pool.submit(_check_os_spec, oc) for oc in os_candidates]
            seen_host_ports: set[tuple[str, int]] = set()
            for fut in (*socks_futs, *os_futs):
                try:
                    res = fut.result()
                except Exception:
                    res = None
                if res is None:
                    continue
                hp_key = (str(res["host"]).lower(), int(res["port"]))
                if hp_key in seen_host_ports:
                    continue
                seen_host_ports.add(hp_key)
                discovered.append(res)
        return discovered

    def sync_auto_discovered_proxies(self, *, enabled: bool = True, timeout: float = 0.10) -> dict[str, Any]:
        """Synchronize `auto_*` local VPN & OS system proxies into the pool without duplicating manual user entries."""
        if not enabled:
            removed_cnt = 0
            to_close_hp: list[tuple[str, int]] = []
            with self._lock:
                for cur in self.db.list_proxies():
                    cid = str(cur["id"])
                    if cid.startswith("auto_"):
                        if self.db.delete_proxy(cid):
                            removed_cnt += 1
                        self._failure_counts.pop(cid, None)
                        self._quarantined_until.pop(cid, None)
                        self._last_used_mono.pop(cid, None)
                        if hasattr(self.quotas, "clear_route_cooldowns"):
                            self.quotas.clear_route_cooldowns(cid)
                        to_close_hp.append((str(cur["host"]), int(cur["port"])))
                if removed_cnt:
                    self._state_gen += 1
            for h, p in to_close_hp:
                self._close_relays_for_host_port(h, p)
            return {"discovered": [], "added": 0, "removed": removed_cnt, "active_auto": 0}

        live_found = self.discover_local_proxies(timeout=timeout)
        found_by_id = {str(item["id"]): item for item in live_found}
        added_cnt = 0
        removed_cnt = 0
        active_auto = 0
        to_close_stale: list[tuple[str, int]] = []
        now = time.time()

        with self._lock:
            existing_rows = self.db.list_proxies()
            manual_host_ports: set[tuple[str, int]] = set()
            existing_auto: dict[str, dict[str, Any]] = {}
            for row in existing_rows:
                rid = str(row["id"])
                hp = (str(row["host"]).lower(), int(row["port"]))
                if rid.startswith("auto_"):
                    existing_auto[rid] = row
                else:
                    manual_host_ports.add(hp)

            # Prune stale auto-discovered entries whose local listener is no longer running (or now added manually)
            for aid, old_row in existing_auto.items():
                old_hp = (str(old_row["host"]).lower(), int(old_row["port"]))
                if aid not in found_by_id or old_hp in manual_host_ports:
                    if self.db.delete_proxy(aid):
                        removed_cnt += 1
                    self._failure_counts.pop(aid, None)
                    self._quarantined_until.pop(aid, None)
                    self._last_used_mono.pop(aid, None)
                    if hasattr(self.quotas, "clear_route_cooldowns"):
                        self.quotas.clear_route_cooldowns(aid)
                    to_close_stale.append((str(old_row["host"]), int(old_row["port"])))

            # Upsert live discovered proxies (respecting user's enabled=False toggle on existing auto_* entries)
            for idx, item in enumerate(live_found):
                aid = str(item["id"])
                hp = (str(item["host"]).lower(), int(item["port"]))
                if hp in manual_host_ports:
                    continue
                prev = existing_auto.get(aid)
                if prev is not None:
                    # A local TCP/SOCKS greeting proves only that the listener is up, not that its upstream
                    # works: keep last_error, failure counts, quarantine and any user-renamed label intact.
                    merged = dict(prev)
                    if not str(prev.get("label") or "").strip():
                        merged["label"] = item["label"]
                    merged["last_latency_ms"] = item["last_latency_ms"]
                    # Rotate password when OS system proxy env vars changed credentials for the same user@host:port
                    if str(prev.get("password") or "") != str(item.get("password") or ""):
                        merged["password"] = item["password"]
                        merged["last_error"] = ""
                        self._clear_quarantine_locked(aid)
                        to_close_stale.append(hp)
                    self.db.upsert_proxy(merged)
                    if merged.get("enabled", True):
                        active_auto += 1
                else:
                    new_entry = dict(item)
                    new_entry["created_at"] = now + (idx * 0.0001)
                    self.db.upsert_proxy(new_entry)
                    added_cnt += 1
                    active_auto += 1

            if added_cnt or removed_cnt or live_found:
                self._state_gen += 1

        for h, p in to_close_stale:
            self._close_relays_for_host_port(h, p)

        ui_discovered = [self._to_ui_proxy(r, now=now) for r in self.db.list_proxies() if str(r["id"]).startswith("auto_")]
        return {
            "discovered": ui_discovered,
            "added": added_cnt,
            "removed": removed_cnt,
            "active_auto": active_auto,
        }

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
        target_url: str = "",
        is_debrid: bool = False,
        exclude_routes: Iterable[str] | None = None,
        preferred_route_id: str = "",
        allow_direct_fallback: bool | None = None,
        sticky_preferred: bool = False,
        allow_dns_lookup: bool = True,
    ) -> RouteSpec:
        """Choose the optimal direct or proxy route honoring bypasses, cooldowns, affinity, and quarantine."""
        if url and is_loopback_url(url):
            return RouteSpec.direct()
        if is_debrid and bool(getattr(settings, "proxy_bypass_debrid", True)):
            return RouteSpec.direct()

        mode = str(getattr(settings, "proxy_mode", "off") or "off").strip().lower()
        eff_allow_direct = (mode != "always_proxy") if allow_direct_fallback is None else bool(allow_direct_fallback)
        eff_hk = (host_key or (host_key_from_url(url) if url else "") or "").strip().lower()
        excluded = {str(r).strip() for r in (exclude_routes or ()) if str(r).strip()}
        pref = str(preferred_route_id or "").strip()
        now = time.time()

        if mode not in ("auto_rotate", "always_proxy"):
            if "direct" not in excluded and (
                not eff_hk or self.quotas.get_active_cooldown(eff_hk, "direct") <= now
            ):
                return RouteSpec.direct()
            ds_off_ids = self._dual_stack_route_ids(
                settings, eff_hk, url, target_url=target_url, now=now, allow_dns_lookup=allow_dns_lookup
            )
            if pref in ds_off_ids and pref not in excluded and (
                not eff_hk or self.quotas.get_active_cooldown(eff_hk, pref) <= now
            ):
                return self._mint_dual_stack_route(pref)
            for ds_id in ds_off_ids:
                if ds_id not in excluded and (
                    not eff_hk or self.quotas.get_active_cooldown(eff_hk, ds_id) <= now
                ):
                    return self._mint_dual_stack_route(ds_id)
            if eff_allow_direct:
                return RouteSpec.direct()
            raise NoHealthyProxyError("No healthy non-cooled-down direct route available")

        if not self._matches_hosts_filter(getattr(settings, "proxy_hosts_filter", ""), eff_hk, url):
            return RouteSpec.direct()

        # Sticky capture route affinity: reuse the exact healthy exit IP that minted an IP-bound CDN link,
        # even on global-quota hosts or when a sibling download later set a host cooldown on that route.
        if sticky_preferred and pref and pref not in excluded:
            with self._lock:
                if pref == "direct":
                    if mode == "auto_rotate":
                        return RouteSpec.direct()
                elif pref in DUAL_STACK_DIRECT_IDS:
                    if mode == "auto_rotate" and self.get_quarantine_remaining(pref, now=now) <= 0.0:
                        return self._mint_dual_stack_route(pref)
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

        ds_auto_ids = (
            self._dual_stack_route_ids(
                settings, eff_hk, url, target_url=target_url, now=now, allow_dns_lookup=allow_dns_lookup
            )
            if (mode == "auto_rotate" and any(ds_id not in excluded for ds_id in DUAL_STACK_DIRECT_IDS))
            else []
        )

        with self._lock:
            healthy = self._get_healthy_proxies(now=now)

            # Honor capture/resume route affinity if preferred route is still healthy & uncooled
            if pref and pref not in excluded:
                if pref == "direct":
                    if mode == "auto_rotate" and (
                        not eff_hk or self.quotas.get_active_cooldown(eff_hk, "direct") <= now
                    ):
                        return RouteSpec.direct()
                elif pref in DUAL_STACK_DIRECT_IDS:
                    if (
                        mode == "auto_rotate"
                        and pref in ds_auto_ids
                        and (not eff_hk or self.quotas.get_active_cooldown(eff_hk, pref) <= now)
                    ):
                        return self._mint_dual_stack_route(pref)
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

                for ds_id in ds_auto_ids:
                    if ds_id not in excluded and (
                        not eff_hk or self.quotas.get_active_cooldown(eff_hk, ds_id) <= now
                    ):
                        return self._mint_dual_stack_route(ds_id)

                if eff_allow_direct:
                    return RouteSpec.direct()
                raise NoHealthyProxyError("No healthy non-cooled-down proxy route available")

            # mode == "always_proxy": prefer highest healthy priority tier (and non-Tor proxies before Tor within
            # the same tier), round-robining within each tier so slow Tor exits never steal traffic from VPN/fast proxies.
            if healthy:
                def _tier_key(p: dict[str, Any]) -> tuple[int, int]:
                    return (int(p.get("priority") or 0), 0 if bool(p.get("tor_isolate")) else 1)

                tiers_desc = sorted({_tier_key(p) for p in healthy}, reverse=True)
                for tier_key in tiers_desc:
                    tier_list = [p for p in healthy if _tier_key(p) == tier_key]
                    n = len(tier_list)
                    start = self._rr_index % n
                    for offset in range(n):
                        idx = (start + offset) % n
                        p = tier_list[idx]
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
        target_url: str = "",
        is_debrid: bool = False,
        allow_dns_lookup: bool = True,
    ) -> list[str]:
        """Return ordered candidate base route IDs applicable for (settings, host_key, url)."""
        if url and is_loopback_url(url):
            return ["direct"]
        if is_debrid and bool(getattr(settings, "proxy_bypass_debrid", True)):
            return ["direct"]
        mode = str(getattr(settings, "proxy_mode", "off") or "off").strip().lower()
        eff_hk = (host_key or (host_key_from_url(url) if url else "") or "").strip().lower()
        now = time.time()
        if mode not in ("auto_rotate", "always_proxy"):
            ds_off = self._dual_stack_route_ids(
                settings, eff_hk, url, target_url=target_url, now=now, allow_dns_lookup=allow_dns_lookup
            )
            return ["direct", *ds_off]
        if mode == "auto_rotate" and not is_ip_scoped_quota_host(eff_hk, url):
            return ["direct"]
        if not self._matches_hosts_filter(getattr(settings, "proxy_hosts_filter", ""), eff_hk, url):
            return ["direct"]
        healthy_ids = [str(p["id"]) for p in self._get_healthy_proxies(now=now)]
        if mode == "auto_rotate":
            ds_auto = self._dual_stack_route_ids(
                settings, eff_hk, url, target_url=target_url, now=now, allow_dns_lookup=allow_dns_lookup
            )
            return ["direct", *healthy_ids, *ds_auto]
        return healthy_ids

    def has_alternate_route(
        self,
        settings: AppSettings,
        host_key: str = "",
        tried_routes: Iterable[str] | None = None,
        *,
        url: str = "",
        target_url: str = "",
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
            if "direct" not in tried and (
                not eff_hk or self.quotas.get_active_cooldown(eff_hk, "direct") <= now
            ):
                return True
            for ds_id in self._dual_stack_route_ids(settings, eff_hk, url, target_url=target_url, now=now):
                if ds_id not in tried and (
                    not eff_hk or self.quotas.get_active_cooldown(eff_hk, ds_id) <= now
                ):
                    return True
            return False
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

        if mode == "auto_rotate":
            for ds_id in self._dual_stack_route_ids(settings, eff_hk, url, target_url=target_url, now=now):
                if ds_id not in tried and (
                    not eff_hk or self.quotas.get_active_cooldown(eff_hk, ds_id) <= now
                ):
                    return True
        return False

    # ── Chromium Relay Endpoint Management ─────────────────────────────

    def ensure_chromium_proxy_endpoint(self, route: RouteSpec) -> tuple[str, str, str]:
        """Return (proxy_server_arg, auth_user, auth_pass) managed by this ProxyManager instance."""
        return ensure_chromium_proxy_endpoint(route, registry=self._relays, lock=self._relay_lock)

    def _close_relays_for_host_port(self, host: str, port: int, *, force_close_all: bool = False) -> None:
        to_close: list[LocalSocksHttpRelay] = []
        h_low = host.strip().lower()
        p_int = int(port)
        active_creds: set[tuple[str, str]] = set()
        rotating_matchers: list[re.Pattern[str]] = []
        if not force_close_all:
            def _compile_rotating_matcher(raw_u: str, raw_p: str, tor_iso: bool) -> re.Pattern[str] | None:
                has_tpl = any(t in raw_u or t in raw_p for t in ("{session}", "{rand}"))
                if has_tpl:
                    seen_tok = False
                    def _tpl_to_rx(text: str) -> str:
                        nonlocal seen_tok
                        parts = re.split(r"(\{session\}|\{rand\})", text)
                        out: list[str] = []
                        for part in parts:
                            if part in ("{session}", "{rand}"):
                                if not seen_tok:
                                    out.append(r"(?P<tok>[A-Za-z0-9._-]+)")
                                    seen_tok = True
                                else:
                                    out.append(r"(?P=tok)")
                            else:
                                out.append(re.escape(part))
                        return "".join(out)
                    u_rx = _tpl_to_rx(raw_u)
                    p_rx = _tpl_to_rx(raw_p)
                    return re.compile(f"^{u_rx}\x00{p_rx}$")
                if tor_iso:
                    prefix = f"{re.escape(raw_u)}-" if raw_u else r"aether-"
                    u_rx = f"{prefix}(?P<tok>[A-Za-z0-9._-]+)"
                    p_rx = re.escape(raw_p) if raw_p else r"(?P=tok)"
                    return re.compile(f"^{u_rx}\x00{p_rx}$")
                return None

            try:
                with self._lock:
                    for p in self.db.list_proxies():
                        if not p.get("enabled", True):
                            continue
                        if str(p.get("host") or "").strip().lower() != h_low or int(p.get("port") or 0) != p_int:
                            continue
                        u_str = str(p.get("username") or "")
                        pw_str = str(p.get("password") or "")
                        active_creds.add((u_str, pw_str))
                        rx = _compile_rotating_matcher(u_str, pw_str, bool(p.get("tor_isolate")))
                        if rx is not None:
                            rotating_matchers.append(rx)
            except Exception:
                pass

        def _should_keep(k: tuple[str, int, str, str, bool]) -> bool:
            if force_close_all:
                return False
            if (k[2], k[3]) in active_creds:
                return True
            if rotating_matchers:
                pair = f"{k[2]}\x00{k[3]}"
                if any(rx.match(pair) for rx in rotating_matchers):
                    return True
            return False

        with self._relay_lock:
            keys = [
                k
                for k in self._relays
                if k[0].lower() == h_low and int(k[1]) == p_int and not _should_keep(k)
            ]
            for k in keys:
                r = self._relays.pop(k, None)
                if r is not None:
                    to_close.append(r)
        with _GLOBAL_RELAY_LOCK:
            g_keys = [
                k
                for k in _GLOBAL_RELAYS
                if k[0].lower() == h_low and int(k[1]) == p_int and not _should_keep(k)
            ]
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

            ctype = (resp.headers.get("content-type") or "").lower()
            raw_body = (resp.text or "").strip()
            if "html" in ctype or raw_body.lower().startswith(("<!doctype", "<html")):
                raise RuntimeError("Proxy returned an HTML error or captive portal instead of an exit IP")

            exit_ip = ""
            try:
                payload = resp.json()
                if isinstance(payload, dict):
                    raw_ip = payload.get("ip") or payload.get("origin") or payload.get("query") or ""
                    exit_ip = str(raw_ip).split(",")[0].strip()[:64]
            except Exception:
                pass
            if not exit_ip:
                txt = raw_body.splitlines()[0].strip() if raw_body else ""
                exit_ip = redact_proxy_secrets(txt, secrets)[:64]

            try:
                ipaddress.ip_address(exit_ip.strip("[]"))
            except ValueError as ip_exc:
                raise RuntimeError(f"Proxy probe returned non-IP response ({exit_ip[:40] or 'empty'})") from ip_exc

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
            report_failure = False
            with self._lock:
                cur = next((p for p in self.db.list_proxies() if str(p["id"]) == pid), None)
                if cur is not None:
                    if bool(cur.get("enabled", True)):
                        report_failure = True
                    else:
                        cur["last_error"] = err_msg
                        self.db.upsert_proxy(cur)
                        self._state_gen += 1
            if report_failure:
                # report_route_failure() notifies state listeners: never call it while holding self._lock
                self.report_route_failure(pid, err_msg)
                cur = next((p for p in self.db.list_proxies() if str(p["id"]) == pid), cur)
            ui_p = self._to_ui_proxy(cur if cur is not None else target)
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
            results: list[dict[str, Any]] = []
            for f in futures:
                try:
                    results.append(f.result())
                except KeyError:
                    # Proxy was deleted concurrently while the batch probe was running; skip cleanly.
                    continue
            return results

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
        auto_cnt = sum(1 for r in all_rows if str(r["id"]).startswith("auto_"))
        ds_info = self.detect_local_ip_families()
        return {
            "mode": str(getattr(settings, "proxy_mode", "off") or "off"),
            "total_proxies": total,
            "enabled_proxies": enabled,
            "healthy_proxies": healthy,
            "quarantined_proxies": quarantined,
            "auto_discovered_proxies": auto_cnt,
            "dual_stack_available": bool(ds_info.get("dual_stack")),
            "dual_stack_failover": bool(getattr(settings, "dual_stack_failover", True)),
            "auto_discover_local_proxies": bool(getattr(settings, "auto_discover_local_proxies", True)),
        }

    def shutdown(self) -> None:
        """Close all managed LocalSocksHttpRelay instances cleanly."""
        self._close_all_relays()
        _shutdown_global_relays()
