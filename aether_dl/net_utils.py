# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Shared HTTP probing, filename sanitization, and MIME/category helpers."""

from __future__ import annotations

from collections import OrderedDict
import ctypes
import errno
import http.cookiejar
import inspect
import ipaddress
import mimetypes
import os
import re
import select
import selectors
import socket
try:
    import ssl
except ImportError:  # pragma: no cover (e.g. win32 platform spoof on Linux CPython)
    ssl = None  # type: ignore[assignment]
import sys
import threading
import time
import weakref
from pathlib import Path, PurePosixPath
from typing import Any, Callable
from urllib.parse import quote, unquote, urljoin, urlparse

import httpx

USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

ARCHIVE_EXTS = {
    ".zip", ".tar", ".gz", ".tgz", ".bz2", ".tbz2", ".xz", ".txz",
    ".7z", ".rar", ".zst", ".tzst", ".lz4", ".iso", ".img",
}
VIDEO_EXTS = {
    ".mp4", ".mkv", ".webm", ".avi", ".mov", ".flv", ".wmv", ".m4v",
    ".ts", ".m3u8", ".mpd",
}
AUDIO_EXTS = {
    ".mp3", ".flac", ".wav", ".ogg", ".opus", ".m4a", ".aac", ".wma", ".alac",
}
SOFTWARE_EXTS = {
    ".appimage", ".deb", ".rpm", ".flatpak", ".flatpakref", ".snap",
    ".exe", ".msi", ".dmg", ".pkg", ".apk", ".bin", ".run", ".sh", ".jar", ".whl",
}
DOCUMENT_EXTS = {
    ".pdf", ".epub", ".mobi", ".azw3", ".doc", ".docx", ".xls", ".xlsx",
    ".ppt", ".pptx", ".csv", ".txt", ".md", ".json", ".xml", ".odt",
}
IMAGE_EXTS = {
    ".png", ".jpg", ".jpeg", ".webp", ".gif", ".svg", ".bmp", ".tiff",
    ".avif", ".heic", ".raw", ".psd",
}

ALL_DOWNLOAD_EXTS = (
    ARCHIVE_EXTS
    | VIDEO_EXTS
    | AUDIO_EXTS
    | SOFTWARE_EXTS
    | DOCUMENT_EXTS
    | IMAGE_EXTS
)


_WIN32_RESERVED_STEM_RE = re.compile(
    r"^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9\u00b9\u00b2\u00b3]|LPT[1-9\u00b9\u00b2\u00b3])$",
    re.IGNORECASE,
)


def _prefix_win32_reserved_stem(name: str) -> str:
    """Prefix '_' onto bare Win32 reserved device stems (CON, PRN, AUX, NUL, COM1..9, LPT1..9), even with extensions."""
    if not name:
        return name
    stem0 = name.split(".", 1)[0].rstrip(" ")
    if stem0 and _WIN32_RESERVED_STEM_RE.fullmatch(stem0):
        return f"_{name}"
    return name


def _truncate_utf8_filename(name: str, max_bytes: int = 240) -> str:
    """Truncate filename to <= max_bytes UTF-8 bytes while preserving extension (including .tar.*)."""
    if len(name.encode("utf-8")) <= max_bytes:
        return name
    lower = name.lower()
    suffix = ""
    for comp in (".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst"):
        if lower.endswith(comp):
            suffix = name[-len(comp):]
            break
    if not suffix:
        p = Path(name)
        if p.suffix and len(p.suffix.encode("utf-8")) <= 32:
            suffix = p.suffix
    stem = name[: len(name) - len(suffix)] if suffix else name
    budget = max(1, max_bytes - len(suffix.encode("utf-8")))
    encoded = stem.encode("utf-8")[:budget]
    trimmed_stem = encoded.decode("utf-8", errors="ignore").rstrip(" .")
    cand = (trimmed_stem or "file") + suffix
    if _WIN32_RESERVED_STEM_RE.fullmatch(cand.split(".", 1)[0].rstrip(" ")):
        if len(cand.encode("utf-8")) + 1 > max_bytes and budget > 1:
            trimmed2 = stem.encode("utf-8")[: budget - 1].decode("utf-8", errors="ignore").rstrip(" .")
            cand = (trimmed2 or "file") + suffix
        if _WIN32_RESERVED_STEM_RE.fullmatch(cand.split(".", 1)[0].rstrip(" ")):
            cand = f"_{cand}"
    return cand


def sanitize_filename(name: str, fallback: str = "download", *, unquote_name: bool = True) -> str:
    """Make a filename safe across Linux and Windows filesystems without dropping valid extensions."""
    raw = unquote(name) if unquote_name else str(name)
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", "", raw).strip()
    cleaned = cleaned.split("/")[-1].split("\\")[-1]
    cleaned = re.sub(r'[<>:"/\\|?*]+', "_", cleaned)
    cleaned = cleaned.strip(" .")
    if not cleaned:
        return fallback
    cleaned = _prefix_win32_reserved_stem(cleaned)
    # Reserve >= 40 bytes headroom below Linux 255-byte NAME_MAX for .aetherpart / .f137.mp4.part suffixes
    return _truncate_utf8_filename(cleaned, max_bytes=215)


def parse_content_disposition(header_val: str | None) -> str | None:
    """Extract filename from Content-Disposition (supports RFC 5987 filename*= & language tags)."""
    if not header_val:
        return None
    rfc5987 = re.search(r"(?:^|[;\s])filename\*\s*=\s*([^']*)'[^']*'([^;]+)", header_val, re.IGNORECASE)
    if rfc5987:
        charset = (rfc5987.group(1) or "utf-8").strip() or "utf-8"
        raw_val = rfc5987.group(2).strip().strip('"')
        try:
            decoded = unquote(raw_val, encoding=charset, errors="replace")
        except LookupError:
            decoded = unquote(raw_val)
        cleaned = sanitize_filename(decoded, "", unquote_name=False)
        if cleaned:
            return cleaned
    quoted = re.search(r'(?:^|[;\s])filename\s*=\s*"((?:\\.|[^"\\])*)"', header_val, re.IGNORECASE)
    if quoted:
        unescaped = re.sub(r"\\(.)", r"\1", quoted.group(1))
        cleaned = sanitize_filename(unescaped, "", unquote_name=False)
        return cleaned or None
    unquoted = re.search(r"(?:^|[;\s])filename\s*=\s*([^;]+)", header_val, re.IGNORECASE)
    if unquoted:
        raw_val = unquoted.group(1).strip().strip('"').strip("'")
        cleaned = sanitize_filename(raw_val, "", unquote_name=False)
        return cleaned or None
    return None


_SPLIT_ARCHIVE_RE = re.compile(
    r"(?:\.(?:7z|zip|rar|tgz|txz|tbz2|tzst|tar(?:\.(?:gz|xz|bz2|zst))?)\.\d{3}|\.part\d+\.rar|\.r\d{2})$",
    re.IGNORECASE,
)


def infer_category(filename: str, content_type: str = "") -> str:
    """Infer semantic category from filename extension and MIME type."""
    lower = filename.lower()
    ext = Path(lower).suffix
    if lower.endswith((".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst")) or _SPLIT_ARCHIVE_RE.search(lower):
        return "archive"
    if ext in ARCHIVE_EXTS:
        return "archive"
    if ext in VIDEO_EXTS or content_type.startswith("video/"):
        return "video"
    if ext in AUDIO_EXTS or content_type.startswith("audio/"):
        return "audio"
    if ext in SOFTWARE_EXTS:
        return "software"
    if ext in DOCUMENT_EXTS or content_type == "application/pdf":
        return "document"
    if ext in IMAGE_EXTS or content_type.startswith("image/"):
        return "image"
    if "zip" in content_type or "tar" in content_type or "compressed" in content_type:
        return "archive"
    return "other"


def filename_from_url(url: str, content_type: str = "") -> str:
    """Derive a sensible filename from URL path and optional MIME type."""
    parsed = urlparse(url)
    candidate = sanitize_filename(PurePosixPath(unquote(parsed.path)).name, "", unquote_name=False)
    if not candidate or candidate in ("download", "uc"):
        # Use .hostname (never .netloc) so embedded 'user:pass@' credentials or IPv6 brackets never become a filename
        try:
            host = (parsed.hostname or "").strip("[]").replace(":", "-") or "download"
        except ValueError:
            host = "download"
        ext = ""
        if content_type and not content_type.startswith("text/html"):
            ext = mimetypes.guess_extension(content_type.split(";")[0].strip()) or ""
        return sanitize_filename(f"{host}{ext}", "download")
    if "." not in candidate and content_type and not content_type.startswith("text/html"):
        ext = mimetypes.guess_extension(content_type.split(";")[0].strip()) or ""
        if ext:
            candidate = f"{candidate}{ext}"
    return candidate


def is_direct_extension(url: str) -> bool:
    """Return True if the URL path ends with a recognized downloadable file extension."""
    path_lower = unquote(urlparse(url).path).lower()
    if path_lower.endswith((".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst")) or _SPLIT_ARCHIVE_RE.search(path_lower):
        return True
    return PurePosixPath(path_lower).suffix in ALL_DOWNLOAD_EXTS


def origin_referer(url: str) -> str:
    """Build a polite origin Referer header for hotlink-protected servers."""
    p = urlparse(url)
    host_port = p.netloc.rpartition("@")[2]  # never leak embedded `user:pass@` credentials into Referer
    if p.scheme in ("http", "https") and host_port:
        return f"{p.scheme}://{host_port}/"
    return ""


_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")
_UNICODE_DOT_TRANS = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})


def _normalize_url_host(raw_host: str) -> str:
    """Normalize Unicode dot separators and IDNA/fullwidth host labels before security checks."""
    host = (raw_host or "").strip().translate(_UNICODE_DOT_TRANS).lower().rstrip(".")
    if not host:
        return ""
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError:
            pass
    return host


def _is_internal_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if an IP address is loopback, RFC1918, link-local, site-local, ULA, CGNAT, unspecified, or non-global."""
    if (
        ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_unspecified
        or ip.is_multicast
        or ip.is_reserved
        or bool(getattr(ip, "is_site_local", False))
    ):
        return True
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET:
        return True
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        return _is_internal_ip(mapped)
    return False


def is_internal_url(url: str) -> bool:
    """Return True if url targets localhost, loopback, RFC1918, link-local (169.254/16, fe80::/10), site-local, ULA, or CGNAT."""
    if not url:
        return False
    try:
        parsed = urlparse(str(url).strip())
    except ValueError:
        return False
    host = _normalize_url_host(parsed.hostname or "")
    if not host:
        return False
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return _is_internal_ip(ipaddress.ip_address(host.strip("[]")))
    except ValueError:
        if re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+)){0,3}", host):
            try:
                packed = socket.inet_aton(host)
                return _is_internal_ip(ipaddress.IPv4Address(packed))
            except OSError:
                pass
    return False


def is_loopback_url(url: str) -> bool:
    """Return True if url targets localhost, 127.0.0.0/8, or ::1."""
    if not url:
        return False
    try:
        parsed = urlparse(str(url).strip())
    except ValueError:
        return False
    host = _normalize_url_host(parsed.hostname or "")
    if not host:
        return False
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        # 0.0.0.0 / :: connect to the local host on Linux, so they must bypass proxies like loopback
        if ip.is_loopback or ip.is_unspecified:
            return True
        mapped = getattr(ip, "ipv4_mapped", None)
        if mapped is not None and (mapped.is_loopback or mapped.is_unspecified):
            return True
    except ValueError:
        # Legacy inet_aton shorthand forms accepted by getaddrinfo: '127.1', '0x7f.1', '2130706433'
        if re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+)){0,3}", host):
            try:
                packed = socket.inet_aton(host)
                if packed[0] == 127 or packed == b"\x00\x00\x00\x00":
                    return True
            except OSError:
                pass
    return False


def normalize_proxy_url(proxy_url: str | None) -> str | None:
    """Normalize proxy URL, auto-upgrading socks5:// -> socks5h:// for remote DNS resolution."""
    if proxy_url is None:
        return None
    raw = str(proxy_url).strip()
    if not raw:
        return None
    low = raw.lower()
    if low.startswith("socks5://"):
        return "socks5h://" + raw[len("socks5://") :]
    if low.startswith("socks5h://"):
        return "socks5h://" + raw[len("socks5h://") :]
    if low.startswith("http://"):
        return "http://" + raw[len("http://") :]
    if low.startswith("https://"):
        return "https://" + raw[len("https://") :]
    return raw


def _client_uses_proxy(client: Any) -> bool:
    """Return True if a real httpx.Client has any proxy transport mounted."""
    mounts = getattr(client, "_mounts", None)
    if not isinstance(mounts, dict):
        return False
    for transport in mounts.values():
        if transport is None:
            continue
        pool_cls = type(getattr(transport, "_pool", None)).__name__
        if "Proxy" in pool_cls:
            return True
    return bool(mounts)


def _can_reuse_probe_client(client: Any, url: str, norm_proxy: str | None, clean_local: str = "") -> bool:
    if client is None:
        return False
    loopback = is_loopback_url(url)
    if norm_proxy and loopback:
        return False
    if isinstance(client, httpx.Client):
        has_proxy = _client_uses_proxy(client)
        if loopback and has_proxy:
            return False
        if norm_proxy is not None and not has_proxy:
            return False
        pool_local = str(
            getattr(getattr(getattr(client, "_transport", None), "_pool", None), "_local_address", None) or ""
        ).strip()
        if loopback and pool_local:
            return False
        if not loopback and norm_proxy is None and pool_local != clean_local:
            return False
    return True


# Raise httpcore's default 64 KiB read slice to 256 KiB to cut syscall & Python loop overhead at 100+ MB/s.
try:
    import httpcore._sync.http11 as _hc_h11

    if getattr(_hc_h11.HTTP11Connection, "READ_NUM_BYTES", 0) < 262144:
        _hc_h11.HTTP11Connection.READ_NUM_BYTES = 262144
except Exception:
    pass

_TCP_NODELAY_OPT: tuple[int, int, int] | None = (
    (socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    if hasattr(socket, "IPPROTO_TCP") and hasattr(socket, "TCP_NODELAY")
    else None
)


def _build_platform_socket_options() -> list[tuple[int, int, int]]:
    """Build platform-safe TCP options: TCP_NODELAY + SO_KEEPALIVE everywhere; 2 MiB SO_RCVBUF on Windows ONLY.

    CRITICAL: Never set SO_RCVBUF on Linux (doing so disables kernel TCP auto-tuning up to 32 MiB).
    """
    opts: list[tuple[int, int, int]] = []
    if _TCP_NODELAY_OPT is not None:
        opts.append(_TCP_NODELAY_OPT)
    if hasattr(socket, "SOL_SOCKET") and hasattr(socket, "SO_KEEPALIVE"):
        opts.append((socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1))
    if sys.platform != "win32" and hasattr(socket, "IPPROTO_TCP"):
        if hasattr(socket, "TCP_KEEPIDLE"):
            opts.append((socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 15))
        if hasattr(socket, "TCP_KEEPINTVL"):
            opts.append((socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 5))
        if hasattr(socket, "TCP_KEEPCNT"):
            opts.append((socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3))
    if sys.platform == "win32" and hasattr(socket, "SOL_SOCKET") and hasattr(socket, "SO_RCVBUF"):
        opts.append((socket.SOL_SOCKET, socket.SO_RCVBUF, 2 * 1024 * 1024))
    return opts


_PLATFORM_SOCKET_OPTIONS: tuple[tuple[int, int, int], ...] = tuple(_build_platform_socket_options())


# ── Single-flight 60s DNS Cache & LRU TLS Session Cache (Direct connections only) ──────────
_DNS_CACHE_TTL_S = 60.0
_DNS_NEG_TTL_S = 1.0
_DNS_CACHE_MAX = 512
_DNS_LOCK = threading.Lock()
_DNS_CACHE: OrderedDict[tuple[str, int, int], tuple[float, list[Any]]] = OrderedDict()
_DNS_NEG_CACHE: OrderedDict[tuple[str, int, int], tuple[float, OSError]] = OrderedDict()
_DNS_INFLIGHT: dict[tuple[str, int, int], threading.Event] = {}

_TLS_SESS_MAX = 256
_TLS_SESS_LOCK = threading.Lock()
_TLS_SESS_CACHE: weakref.WeakKeyDictionary[Any, OrderedDict[tuple[str, int], Any]] = weakref.WeakKeyDictionary()

_CFFI_SHARE_LOCK = threading.Lock()
_SHARED_DIRECT_CFFI_SHARE: Any = None


def _get_shared_direct_cffi_share(curl_cffi_mod: Any) -> Any:
    """Return a thread-safe process-wide CurlShare(connect=False, dns=True, ssl_session=True) for direct workers."""
    global _SHARED_DIRECT_CFFI_SHARE
    with _CFFI_SHARE_LOCK:
        if _SHARED_DIRECT_CFFI_SHARE is not None:
            return _SHARED_DIRECT_CFFI_SHARE
        curl_share_cls = getattr(curl_cffi_mod, "CurlShare", None)
        if not callable(curl_share_cls):
            return None
        try:
            _SHARED_DIRECT_CFFI_SHARE = curl_share_cls(connect=False, dns=True, ssl_session=True)
            return _SHARED_DIRECT_CFFI_SHARE
        except Exception:
            return None


def _is_ip_literal_or_loopback(host: str) -> bool:
    h = _normalize_url_host(host).strip("[]")
    if not h or h == "localhost" or h.endswith(".localhost"):
        return True
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def _dns_cache_lookup(host: str, port: int, family: int) -> list[Any]:
    """Single-flight 60s TTL DNS lookup so 32 cold-start workers issue 1 getaddrinfo instead of 32."""
    key = (host.lower(), int(port), int(family))
    now = time.monotonic()
    while True:
        with _DNS_LOCK:
            entry = _DNS_CACHE.get(key)
            if entry is not None and (now - entry[0]) < _DNS_CACHE_TTL_S:
                _DNS_CACHE.move_to_end(key)
                return list(entry[1])
            neg = _DNS_NEG_CACHE.get(key)
            if neg is not None and (now - neg[0]) < _DNS_NEG_TTL_S:
                raise neg[1]
            inflight = _DNS_INFLIGHT.get(key)
            if inflight is None:
                inflight = threading.Event()
                _DNS_INFLIGHT[key] = inflight
                is_owner = True
            else:
                is_owner = False
        if not is_owner:
            inflight.wait(timeout=5.0)
            now = time.monotonic()
            with _DNS_LOCK:
                entry = _DNS_CACHE.get(key)
                if entry is not None and (now - entry[0]) < _DNS_CACHE_TTL_S:
                    _DNS_CACHE.move_to_end(key)
                    return list(entry[1])
                neg = _DNS_NEG_CACHE.get(key)
                if neg is not None and (now - neg[0]) < _DNS_NEG_TTL_S:
                    raise neg[1]
            return socket.getaddrinfo(host, port, family, socket.SOCK_STREAM)
        try:
            infos = socket.getaddrinfo(host, port, family, socket.SOCK_STREAM)
            with _DNS_LOCK:
                _DNS_NEG_CACHE.pop(key, None)
                _DNS_CACHE[key] = (time.monotonic(), list(infos))
                _DNS_CACHE.move_to_end(key)
                while len(_DNS_CACHE) > _DNS_CACHE_MAX:
                    _DNS_CACHE.popitem(last=False)
            return infos
        except OSError as exc:
            with _DNS_LOCK:
                _DNS_NEG_CACHE[key] = (time.monotonic(), exc)
                _DNS_NEG_CACHE.move_to_end(key)
                while len(_DNS_NEG_CACHE) > 128:
                    _DNS_NEG_CACHE.popitem(last=False)
            raise
        finally:
            with _DNS_LOCK:
                _DNS_INFLIGHT.pop(key, None)
            inflight.set()


def _dns_cache_evict(host: str, port: int, family: int) -> None:
    key = (host.lower(), int(port), int(family))
    with _DNS_LOCK:
        _DNS_CACHE.pop(key, None)
        _DNS_NEG_CACHE.pop(key, None)


def _dns_cache_promote(host: str, port: int, family: int, working_info: Any) -> None:
    """Move a newly verified reachable address to index 0 so peer workers avoid repeating failed IPv6/IPv4 hops."""
    key = (host.lower(), int(port), int(family))
    with _DNS_LOCK:
        entry = _DNS_CACHE.get(key)
        if entry is None:
            return
        ts, infos = entry
        if len(infos) <= 1 or infos[0] == working_info:
            return
        reordered = [working_info] + [x for x in infos if x != working_info]
        _DNS_CACHE[key] = (ts, reordered)


def clear_network_caches() -> None:
    """Clear in-process DNS and TLS session caches (e.g. after IP reconnect or network change)."""
    global _SHARED_DIRECT_CFFI_SHARE
    with _DNS_LOCK:
        _DNS_CACHE.clear()
        _DNS_NEG_CACHE.clear()
    with _TLS_SESS_LOCK:
        _TLS_SESS_CACHE.clear()
    with _CFFI_SHARE_LOCK:
        # Drop global reference so active sessions finish safely while fresh workers get clean DNS/TLS caches.
        _SHARED_DIRECT_CFFI_SHARE = None


def _tls_session_get(host: str, port: int, ssl_context: Any) -> Any:
    key = (host.lower(), int(port))
    with _TLS_SESS_LOCK:
        try:
            bucket = _TLS_SESS_CACHE.get(ssl_context)
        except TypeError:
            return None
        if bucket is None:
            return None
        sess = bucket.get(key)
        if sess is not None:
            bucket.move_to_end(key)
        return sess


def _tls_session_put(host: str, port: int, ssl_context: Any, sess: Any) -> None:
    if sess is None or not host or ssl_context is None:
        return
    key = (host.lower(), int(port))
    with _TLS_SESS_LOCK:
        try:
            bucket = _TLS_SESS_CACHE.get(ssl_context)
            if bucket is None:
                bucket = OrderedDict()
                _TLS_SESS_CACHE[ssl_context] = bucket
        except TypeError:
            return
        bucket[key] = sess
        bucket.move_to_end(key)
        while len(bucket) > _TLS_SESS_MAX:
            bucket.popitem(last=False)


def _tls_session_evict(host: str, port: int, ssl_context: Any) -> None:
    if not host or ssl_context is None:
        return
    key = (host.lower(), int(port))
    with _TLS_SESS_LOCK:
        try:
            bucket = _TLS_SESS_CACHE.get(ssl_context)
        except TypeError:
            return
        if bucket is not None:
            bucket.pop(key, None)


if ssl is not None:

    class _ThreadSafeSSLContext(ssl.SSLContext):
        """SSLContext subclass preventing httpcore's concurrent set_alpn_protocols() mutation race across worker threads."""

        def __init__(self, protocol: int = ssl.PROTOCOL_TLS_CLIENT) -> None:
            # ssl.SSLContext.__new__ consumes `protocol`; super().__init__() (object.__init__) takes no arguments.
            super().__init__()
            self.options |= getattr(ssl, "OP_NO_COMPRESSION", 0)
            self._alpn_lock = threading.Lock()
            self._fixed_alpn: tuple[str, ...] = ()

        def set_alpn_protocols(self, alpn_protocols: Any) -> None:  # type: ignore[override]
            tup = tuple(alpn_protocols)
            if tup == self._fixed_alpn:
                return
            with self._alpn_lock:
                if tup == self._fixed_alpn:
                    return
                super().set_alpn_protocols(list(tup))
                self._fixed_alpn = tup
else:
    _ThreadSafeSSLContext = None  # type: ignore[assignment,misc]


_UNSET_TIMEOUT = object()

try:
    import httpcore as _httpcore
    from httpcore._backends.sync import SyncBackend as _BaseSyncBackend, SyncStream as _BaseSyncStream
    from httpcore._exceptions import (
        ConnectError as _HCConnectError,
        ConnectTimeout as _HCConnectTimeout,
        ReadError as _HCReadError,
        ReadTimeout as _HCReadTimeout,
        WriteError as _HCWriteError,
        WriteTimeout as _HCWriteTimeout,
        map_exceptions as _hc_map_exceptions,
    )

    class _FastSyncStream(_BaseSyncStream):
        """SyncStream with cached settimeout, TLS session resumption, and optional interruptible soft-stall read slices."""

        def __init__(
            self,
            sock: socket.socket,
            *,
            peer_port: int = 0,
            tls_host_key: str = "",
            tls_ssl_context: Any = None,
            enable_tls_cache: bool = True,
        ) -> None:
            super().__init__(sock)
            self._last_timeout: Any = _UNSET_TIMEOUT
            self._peer_port: int = int(peer_port or 0)
            self._stop_check: Callable[[], bool] | None = None
            self._stall_timeout_fn: Callable[[], float] | None = None
            self._enable_tls_cache: bool = bool(enable_tls_cache)
            self._tls_host_key: str = tls_host_key
            self._tls_ssl_context: Any = tls_ssl_context
            self._tls_sess_saved: bool = not bool(enable_tls_cache and tls_host_key and tls_ssl_context is not None)
            self._tls_buf: bytearray | None = None
            self._tls_mv: memoryview | None = None

        def _capture_tls_session_once(self) -> None:
            if self._tls_sess_saved:
                return
            self._tls_sess_saved = True
            try:
                sess = getattr(self._sock, "session", None)
                if sess is not None and self._tls_host_key and self._tls_ssl_context is not None:
                    _tls_session_put(self._tls_host_key, self._peer_port, self._tls_ssl_context, sess)
            except Exception:
                pass

        def _set_timeout_cached(self, timeout: float | None) -> None:
            if timeout != self._last_timeout:
                self._sock.settimeout(timeout)
                self._last_timeout = timeout

        def _recv_coalesced(self, max_bytes: int, read_timeout: float | None) -> bytes:
            """Coalesce already-buffered TLS records (16 KiB each) into one chunk up to `max_bytes`."""
            self._set_timeout_cached(read_timeout)
            sock = self._sock
            if ssl is None or not isinstance(sock, ssl.SSLSocket) or max_bytes <= 16384:
                return sock.recv(max_bytes)
            buf = self._tls_buf
            if buf is None or len(buf) < max_bytes:
                if self._tls_mv is not None:
                    self._tls_mv.release()
                buf = bytearray(max(max_bytes, 262144))
                self._tls_buf = buf
                self._tls_mv = memoryview(buf)
            mv = self._tls_mv
            assert mv is not None
            n = sock.recv_into(mv[:max_bytes])
            if n <= 0:
                return b""
            total = n
            # Full 16 KiB TLS record (or pending decrypted bytes) signals more data may already be buffered.
            if total < max_bytes and (n >= 16384 or sock.pending() > 0):
                self._set_timeout_cached(0.0)
                drain_iters = 0
                while total < max_bytes and drain_iters < 16:
                    drain_iters += 1
                    try:
                        n2 = sock.recv_into(mv[total:max_bytes])
                    except (ssl.SSLWantReadError, ssl.SSLWantWriteError, BlockingIOError, socket.timeout, OSError):
                        # Never discard already-decrypted bytes in mv[:total] on EOF/reset/KeyUpdate;
                        # if the HTTP parser genuinely expects more bytes, the next read() surfaces it cleanly.
                        break
                    if n2 <= 0:
                        break
                    total += n2
                    if n2 < 16384 and sock.pending() == 0:
                        break
            return bytes(mv[:total])

        def close(self) -> None:
            if self._tls_mv is not None:
                try:
                    self._tls_mv.release()
                except Exception:
                    pass
                self._tls_mv = None
                self._tls_buf = None
            super().close()

        def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
            stop_fn = self._stop_check
            stall_fn = self._stall_timeout_fn
            if stop_fn is None and stall_fn is None:
                with _hc_map_exceptions({socket.timeout: _HCReadTimeout, OSError: _HCReadError}):
                    data = self._recv_coalesced(max_bytes, timeout)
                if not self._tls_sess_saved and data:
                    self._capture_tls_session_once()
                return data

            # Slice long blocking reads into <= 2.0s ticks so Pause/Cancel is fast and stalled workers recycle quickly.
            start: float | None = None
            base_limit = float(timeout) if (timeout is not None and timeout > 0) else 30.0
            with _hc_map_exceptions({socket.timeout: _HCReadTimeout, OSError: _HCReadError}):
                while True:
                    if stop_fn is not None and stop_fn():
                        raise socket.timeout("Transfer stopped")
                    eff_limit = base_limit
                    if stall_fn is not None:
                        try:
                            st_val = float(stall_fn())
                            if st_val > 0.0:
                                eff_limit = min(eff_limit, st_val)
                        except Exception:
                            pass
                    if start is None:
                        rem = eff_limit
                    else:
                        rem = eff_limit - (time.monotonic() - start)
                        if rem <= 0.0:
                            raise socket.timeout("Read stalled")
                    slice_t = 2.0 if rem >= 2.0 else round(max(0.2, rem), 2)
                    try:
                        data = self._recv_coalesced(max_bytes, slice_t)
                        if not self._tls_sess_saved and data:
                            self._capture_tls_session_once()
                        return data
                    except socket.timeout:
                        if stop_fn is not None and stop_fn():
                            raise
                        if start is None:
                            start = time.monotonic() - slice_t
                        if (time.monotonic() - start) >= eff_limit:
                            raise
                        continue

        def write(self, buffer: bytes, timeout: float | None = None) -> None:
            if not buffer:
                return
            with _hc_map_exceptions({socket.timeout: _HCWriteTimeout, OSError: _HCWriteError}):
                self._set_timeout_cached(timeout)
                mv = memoryview(buffer)
                total = len(mv)
                sent = 0
                while sent < total:
                    n = self._sock.send(mv[sent:])
                    if n <= 0:
                        raise OSError("Socket closed during write")
                    sent += n

        def start_tls(
            self,
            ssl_context: Any,
            server_hostname: str | None = None,
            timeout: float | None = None,
        ) -> Any:
            if ssl is None or isinstance(self._sock, ssl.SSLSocket):
                return super().start_tls(ssl_context, server_hostname=server_hostname, timeout=timeout)
            host_key = str(server_hostname or "")
            use_tls_cache = self._enable_tls_cache and bool(host_key)
            cached_sess = _tls_session_get(host_key, self._peer_port, ssl_context) if use_tls_cache else None
            with _hc_map_exceptions({socket.timeout: _HCConnectTimeout, OSError: _HCConnectError}):
                try:
                    self._set_timeout_cached(timeout)
                    if cached_sess is not None:
                        try:
                            sock = ssl_context.wrap_socket(
                                self._sock, server_hostname=server_hostname, session=cached_sess
                            )
                        except ValueError:
                            _tls_session_evict(host_key, self._peer_port, ssl_context)
                            sock = ssl_context.wrap_socket(self._sock, server_hostname=server_hostname)
                        except ssl.SSLError:
                            _tls_session_evict(host_key, self._peer_port, ssl_context)
                            raise
                    else:
                        sock = ssl_context.wrap_socket(self._sock, server_hostname=server_hostname)
                except Exception:
                    self.close()
                    raise
            if use_tls_cache:
                try:
                    sess = getattr(sock, "session", None)
                    if sess is not None:
                        _tls_session_put(host_key, self._peer_port, ssl_context, sess)
                except Exception:
                    pass
            # Under TLS 1.3 (RFC 8446), NewSessionTicket arrives post-handshake on the first recv():
            # capture it lazily inside _FastSyncStream.read() when enable_tls_cache is True.
            return _FastSyncStream(
                sock,
                peer_port=self._peer_port,
                tls_host_key=host_key if use_tls_cache else "",
                tls_ssl_context=ssl_context if use_tls_cache else None,
                enable_tls_cache=self._enable_tls_cache,
            )

    class _FastSyncBackend(_BaseSyncBackend):
        """SyncBackend with optional single-flight 60s DNS caching, RFC 8305 Happy Eyeballs, SSRF IP blocking, and TLS resumption."""

        def __init__(
            self,
            *,
            enable_dns_cache: bool = True,
            enable_tls_cache: bool = True,
            block_internal_ips: bool = False,
        ) -> None:
            super().__init__()
            self._enable_dns_cache = bool(enable_dns_cache)
            self._enable_tls_cache = bool(enable_tls_cache)
            self._block_internal_ips = bool(block_internal_ips)

        @staticmethod
        def _apply_socket_options(sock: socket.socket, opts: list[Any]) -> None:
            for option in opts:
                try:
                    sock.setsockopt(*option)
                except OSError:
                    pass
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass

        @staticmethod
        def _interleave_families(infos: list[Any]) -> list[Any]:
            """RFC 8305 address ordering: keep index 0 family first, alternate with opposite family."""
            if len(infos) <= 1:
                return infos
            first_af = infos[0][0]
            primary = [x for x in infos if x[0] == first_af]
            secondary = [x for x in infos if x[0] != first_af]
            if not secondary:
                return infos
            out: list[Any] = []
            i = j = 0
            while i < len(primary) or j < len(secondary):
                if i < len(primary):
                    out.append(primary[i])
                    i += 1
                if j < len(secondary):
                    out.append(secondary[j])
                    j += 1
            return out

        def _connect_happy_eyeballs(
            self,
            infos: list[Any],
            opts: list[Any],
            source_address: tuple[str, int] | None,
            timeout: float | None,
        ) -> tuple[socket.socket, Any]:
            """Staggered non-blocking RFC 8305 Happy Eyeballs under a single overall connect deadline."""
            ordered = self._interleave_families(infos)
            overall_timeout = float(timeout) if (timeout is not None and timeout > 0) else 10.0
            deadline = time.monotonic() + overall_timeout
            stagger_s = 0.2
            use_win_select = sys.platform == "win32"
            sel: selectors.BaseSelector | None = None if use_win_select else selectors.DefaultSelector()
            pending: dict[socket.socket, Any] = {}
            last_err: OSError | None = None
            winner: tuple[socket.socket, Any] | None = None
            next_idx = 0
            next_launch_at = 0.0

            def _launch_one() -> tuple[socket.socket, Any] | None:
                nonlocal next_idx, last_err
                while next_idx < len(ordered):
                    info_tuple = ordered[next_idx]
                    next_idx += 1
                    af, socktype, proto, _canon, sa = info_tuple
                    cand: socket.socket | None = None
                    try:
                        cand = socket.socket(af, socktype, proto)
                        self._apply_socket_options(cand, opts)
                        if source_address is not None:
                            cand.bind(source_address)
                        cand.setblocking(False)
                        err_code = cand.connect_ex(sa)
                        if err_code == 0:
                            cand.settimeout(timeout)
                            return (cand, info_tuple)
                        if err_code in (errno.EINPROGRESS, errno.EWOULDBLOCK, 10035, 10036):
                            if sel is not None:
                                sel.register(cand, selectors.EVENT_WRITE, info_tuple)
                            pending[cand] = info_tuple
                            return None
                        if sys.platform == "win32":
                            err_msg = (
                                ctypes.FormatError(err_code)
                                if hasattr(ctypes, "FormatError")
                                else os.strerror(err_code)
                            )
                            raise OSError(None, err_msg, None, err_code)
                        raise OSError(err_code, os.strerror(err_code))
                    except OSError as exc:
                        last_err = exc
                        if cand is not None:
                            try:
                                cand.close()
                            except OSError:
                                pass
                return None

            try:
                while winner is None:
                    now = time.monotonic()
                    if now >= deadline:
                        raise socket.timeout("timed out")
                    if next_idx < len(ordered) and (not pending or now >= next_launch_at):
                        immediate = _launch_one()
                        if immediate is not None:
                            winner = immediate
                            break
                        next_launch_at = time.monotonic() + stagger_s
                        if not pending and next_idx < len(ordered):
                            continue
                    if not pending:
                        break
                    wait_s = deadline - time.monotonic()
                    if next_idx < len(ordered):
                        wait_s = min(wait_s, max(0.01, next_launch_at - time.monotonic()))
                    if wait_s <= 0:
                        raise socket.timeout("timed out")
                    ready_entries: list[tuple[Any, Any, bool]] = []
                    if use_win_select:
                        # WinSock reports failed non-blocking connect() in exceptfds (not writefds).
                        _, writable, exceptional = select.select([], list(pending), list(pending), wait_s)
                        writable_set = set(writable)
                        seen_ready: set[Any] = set()
                        for cand_s in (*writable, *exceptional):
                            if cand_s in seen_ready:
                                continue
                            seen_ready.add(cand_s)
                            ready_entries.append((cand_s, pending.get(cand_s), cand_s in writable_set))
                    else:
                        assert sel is not None
                        events = sel.select(timeout=wait_s)
                        for key, _mask in events:
                            ready_entries.append((key.fileobj, key.data, True))
                    for cand_sock, info_tuple, is_writable in ready_entries:
                        if sel is not None:
                            try:
                                sel.unregister(cand_sock)
                            except Exception:
                                pass
                        popped_info = pending.pop(cand_sock, info_tuple)  # type: ignore[arg-type]
                        if popped_info is not None:
                            info_tuple = popped_info
                        so_err = cand_sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)  # type: ignore[union-attr]
                        if so_err == 0 and is_writable:
                            cand_sock.settimeout(timeout)  # type: ignore[union-attr]
                            winner = (cand_sock, info_tuple)  # type: ignore[assignment]
                            break
                        if so_err == 0 and not is_writable:
                            so_err = 10061 if sys.platform == "win32" else errno.ECONNREFUSED
                        if sys.platform == "win32":
                            so_msg = (
                                ctypes.FormatError(so_err)
                                if hasattr(ctypes, "FormatError")
                                else os.strerror(so_err)
                            )
                            last_err = OSError(None, so_msg, None, so_err)
                        else:
                            last_err = OSError(so_err, os.strerror(so_err))
                        try:
                            cand_sock.close()  # type: ignore[union-attr]
                        except OSError:
                            pass
            finally:
                for leftover in list(pending):
                    if sel is not None:
                        try:
                            sel.unregister(leftover)
                        except Exception:
                            pass
                    try:
                        leftover.close()
                    except OSError:
                        pass
                if sel is not None:
                    sel.close()

            if winner is not None:
                return winner
            if last_err is not None:
                raise last_err
            raise OSError("Happy Eyeballs connect failed")

        def connect_tcp(
            self,
            host: str,
            port: int,
            timeout: float | None = None,
            local_address: str | None = None,
            socket_options: Any = None,
        ) -> Any:
            opts = list(socket_options) if socket_options else []
            source_address = None if local_address is None else (local_address, 0)
            family = 0
            if local_address:
                try:
                    family = (
                        socket.AF_INET6
                        if isinstance(ipaddress.ip_address(local_address.strip("[]")), ipaddress.IPv6Address)
                        else socket.AF_INET
                    )
                except ValueError:
                    family = 0

            use_cache = self._enable_dns_cache and not _is_ip_literal_or_loopback(host)
            with _hc_map_exceptions({socket.timeout: _HCConnectTimeout, OSError: _HCConnectError}):
                sock: socket.socket | None = None
                infos = _dns_cache_lookup(host, port, family) if use_cache else socket.getaddrinfo(
                    host, port, family, socket.SOCK_STREAM
                )
                if not infos:
                    raise OSError(f"getaddrinfo returned an empty list for {host}:{port}")
                if self._block_internal_ips:
                    for _af, _st, _pr, _cn, _sa in infos:
                        ip_str = str(_sa[0]).split("%", 1)[0]
                        try:
                            if _is_internal_ip(ipaddress.ip_address(ip_str)):
                                raise httpx.ConnectError(
                                    "Blocked connection from a remote URL to an internal network address"
                                )
                        except ValueError:
                            pass
                if len(infos) > 1 and not _is_ip_literal_or_loopback(host):
                    try:
                        sock, winning_info = self._connect_happy_eyeballs(infos, opts, source_address, timeout)
                        if use_cache and winning_info != infos[0]:
                            _dns_cache_promote(host, port, family, winning_info)
                    except OSError:
                        if use_cache:
                            _dns_cache_evict(host, port, family)
                        raise
                else:
                    last_err: OSError | None = None
                    deadline = (time.monotonic() + float(timeout)) if (timeout is not None and timeout > 0) else None
                    for idx_info, info_tuple in enumerate(infos):
                        af, socktype, proto, _canon, sa = info_tuple
                        cand: socket.socket | None = None
                        try:
                            rem_t = (deadline - time.monotonic()) if deadline is not None else timeout
                            if rem_t is not None and rem_t <= 0:
                                raise socket.timeout("timed out")
                            cand = socket.socket(af, socktype, proto)
                            # Apply SO_RCVBUF / SO_KEEPALIVE / TCP_NODELAY BEFORE connect() so RFC 7323 window scaling negotiates in SYN
                            self._apply_socket_options(cand, opts)
                            if rem_t is not None:
                                cand.settimeout(rem_t)
                            if source_address is not None:
                                cand.bind(source_address)
                            cand.connect(sa)
                            sock = cand
                            if use_cache and idx_info > 0:
                                _dns_cache_promote(host, port, family, info_tuple)
                            break
                        except OSError as exc:
                            last_err = exc
                            if cand is not None:
                                try:
                                    cand.close()
                                except OSError:
                                    pass
                    if sock is None:
                        if use_cache:
                            _dns_cache_evict(host, port, family)
                        if last_err is not None:
                            raise last_err
                        raise OSError(f"getaddrinfo returned an empty list for {host}:{port}")
            return _FastSyncStream(sock, peer_port=port, enable_tls_cache=self._enable_tls_cache)

    _FAST_SYNC_BACKEND = _FastSyncBackend(enable_dns_cache=True, enable_tls_cache=True, block_internal_ips=False)
    _FAST_SYNC_BACKEND_SAFE = _FastSyncBackend(enable_dns_cache=True, enable_tls_cache=True, block_internal_ips=True)
    _FAST_PROXY_SYNC_BACKEND = _FastSyncBackend(enable_dns_cache=False, enable_tls_cache=False, block_internal_ips=False)
    _FAST_PROXY_SYNC_BACKEND_SAFE = _FastSyncBackend(enable_dns_cache=False, enable_tls_cache=False, block_internal_ips=True)
except Exception:
    _httpcore = None  # type: ignore[assignment]
    _FastSyncStream = None  # type: ignore[assignment]
    _FAST_SYNC_BACKEND = None
    _FAST_SYNC_BACKEND_SAFE = None
    _FAST_PROXY_SYNC_BACKEND = None
    _FAST_PROXY_SYNC_BACKEND_SAFE = None


def configure_client_tcp_nodelay(
    client: Any,
    *,
    enable_fast_backend: bool = True,
    block_internal_ips: bool = False,
) -> Any:
    """Enable platform-safe TCP options (TCP_NODELAY, SO_KEEPALIVE, Windows SO_RCVBUF), interruptible streams, DNS SSRF blocking, and TLS resumption."""
    if client is None or _TCP_NODELAY_OPT is None:
        return client
    transports: list[Any] = []
    main_tr = getattr(client, "_transport", None)
    if main_tr is not None:
        transports.append(main_tr)
    mounts = getattr(client, "_mounts", None)
    if isinstance(mounts, dict):
        for tr in mounts.values():
            if tr is not None and tr not in transports:
                transports.append(tr)
    for tr in transports:
        pool = getattr(tr, "_pool", None)
        if pool is not None and hasattr(pool, "_socket_options"):
            try:
                existing = list(getattr(pool, "_socket_options", None) or [])
                changed = False
                for opt in _PLATFORM_SOCKET_OPTIONS:
                    if opt not in existing:
                        existing.append(opt)
                        changed = True
                if changed:
                    pool._socket_options = existing
            except Exception:
                pass
        if (
            pool is not None
            and type(getattr(pool, "_network_backend", None)).__name__ == "SyncBackend"
        ):
            pool_cls = type(pool).__name__
            chosen_backend = None
            if enable_fast_backend and _FAST_SYNC_BACKEND is not None and pool_cls == "ConnectionPool":
                chosen_backend = _FAST_SYNC_BACKEND_SAFE if block_internal_ips else _FAST_SYNC_BACKEND
            elif _FAST_PROXY_SYNC_BACKEND is not None and pool_cls in ("ConnectionPool", "HTTPProxy", "SOCKSProxy"):
                # Proxied pools dial the user's configured proxy host (often 127.0.0.1 for Tor/local proxies);
                # only direct ConnectionPools apply DNS-level internal-IP blocking.
                if pool_cls == "ConnectionPool" and block_internal_ips and _FAST_PROXY_SYNC_BACKEND_SAFE is not None:
                    chosen_backend = _FAST_PROXY_SYNC_BACKEND_SAFE
                else:
                    chosen_backend = _FAST_PROXY_SYNC_BACKEND
            if chosen_backend is not None:
                try:
                    pool._network_backend = chosen_backend
                except Exception:
                    pass
    return client


def apply_stream_tcp_nodelay(
    resp: Any,
    *,
    stop_check: Callable[[], bool] | None = None,
    stall_timeout_fn: Callable[[], float] | None = None,
) -> None:
    """Apply TCP_NODELAY and optional interruptible soft-stall hooks to an active httpx response stream."""
    if resp is None:
        return
    try:
        exts = getattr(resp, "extensions", None)
        net_stream = exts.get("network_stream") if isinstance(exts, dict) else None
        if net_stream is not None and (stop_check is not None or stall_timeout_fn is not None):
            if hasattr(net_stream, "_stop_check"):
                net_stream._stop_check = stop_check
            if hasattr(net_stream, "_stall_timeout_fn"):
                net_stream._stall_timeout_fn = stall_timeout_fn
        if _TCP_NODELAY_OPT is not None:
            extra_fn = getattr(net_stream, "get_extra_info", None)
            raw_sock = extra_fn("socket") if callable(extra_fn) else None
            setsockopt_fn = getattr(raw_sock, "setsockopt", None)
            if callable(setsockopt_fn):
                setsockopt_fn(*_TCP_NODELAY_OPT)
    except Exception:
        pass


_SSL_CTX_LOCK = threading.Lock()
_SHARED_SSL_CTX: dict[bool, Any] = {}


def _default_ssl_context(http2: bool = False) -> Any:
    """Return a cached thread-safe TLS context so multi-chunk workers never reload CA stores or race on ALPN."""
    key = bool(http2)
    cached = _SHARED_SSL_CTX.get(key)
    if cached is not None:
        return cached
    with _SSL_CTX_LOCK:
        cached = _SHARED_SSL_CTX.get(key)
        if cached is None:
            try:
                if ssl is None or _ThreadSafeSSLContext is None:
                    raise RuntimeError("ssl unavailable")
                import certifi

                ctx = _ThreadSafeSSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.load_verify_locations(cafile=certifi.where())
                ctx.check_hostname = True
                ctx.verify_mode = ssl.CERT_REQUIRED
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                ctx.set_alpn_protocols(["h2", "http/1.1"] if key else ["http/1.1"])
                cached = ctx
            except Exception:
                cached = httpx.create_ssl_context()
                if key:
                    try:
                        cached.set_alpn_protocols(["h2", "http/1.1"])
                    except Exception:
                        pass
            _SHARED_SSL_CTX[key] = cached
        return cached


class LoopbackRedirectBlocked(httpx.RequestError):
    """Raised when a remote URL attempts to redirect or resolve to a loopback address (local SSRF guard)."""


def _attach_remote_loopback_guard(kwargs: dict[str, Any], target_url: str) -> None:
    """Install a pre-request hook blocking remote -> internal/loopback hops whenever `target_url` is public."""
    if not target_url or is_internal_url(target_url):
        return

    def _guard_loopback(request: httpx.Request) -> None:
        if is_internal_url(str(request.url)):
            raise LoopbackRedirectBlocked(
                "Blocked redirect from a remote URL to a loopback or internal network address",
                request=request,
            )

    existing_hooks = kwargs.get("event_hooks")
    merged: dict[str, list[Any]] = {}
    if isinstance(existing_hooks, dict):
        for hk, hlist in existing_hooks.items():
            merged[hk] = list(hlist) if isinstance(hlist, (list, tuple)) else []
    req_hooks = merged.get("request") or []
    merged["request"] = [_guard_loopback, *req_hooks]
    kwargs["event_hooks"] = merged


def make_http_client(
    *,
    proxy_url: str | None = None,
    local_address: str | None = None,
    target_url: str = "",
    **kwargs: Any,
) -> httpx.Client:
    """Construct an httpx.Client honoring loopback bypass, dual-stack local_address binding, remote-DNS proxy normalization, TCP options, and direct DNS/TLS caching."""
    if "verify" not in kwargs and "SSL_CERT_FILE" not in os.environ and "SSL_CERT_DIR" not in os.environ:
        try:
            kwargs["verify"] = _default_ssl_context(bool(kwargs.get("http2", False)))
        except Exception:
            pass
    elif "verify" not in kwargs and ssl is not None and not kwargs.get("trust_env", False):
        # trust_env=False below must still honor an explicit SSL_CERT_FILE / SSL_CERT_DIR CA bundle
        try:
            cafile = os.environ.get("SSL_CERT_FILE") or None
            capath = None if cafile else (os.environ.get("SSL_CERT_DIR") or None)
            if cafile or capath:
                kwargs["verify"] = ssl.create_default_context(cafile=cafile, capath=capath)
        except Exception:
            pass
    if target_url and is_loopback_url(target_url):
        kwargs["proxy"] = None
        kwargs["trust_env"] = False
        return configure_client_tcp_nodelay(httpx.Client(**kwargs), enable_fast_backend=True, block_internal_ips=False)
    block_internal = bool(target_url and not is_internal_url(target_url))
    # Any client opened for a remote target must never follow redirects or DNS onto local/internal services
    _attach_remote_loopback_guard(kwargs, target_url)
    norm_proxy = normalize_proxy_url(proxy_url)
    if norm_proxy is not None:
        kwargs["proxy"] = norm_proxy
        kwargs["trust_env"] = False
        # Preserve proxy DNS privacy: disable direct DNS cache backend on proxied clients
        return configure_client_tcp_nodelay(httpx.Client(**kwargs), enable_fast_backend=False, block_internal_ips=False)
    clean_local = str(local_address or "").strip()
    if clean_local and "transport" not in kwargs:
        kwargs["proxy"] = None
        kwargs["trust_env"] = False
        tr_kwargs: dict[str, Any] = {
            "verify": kwargs.get("verify", True),
            "http1": bool(kwargs.get("http1", True)),
            "http2": bool(kwargs.get("http2", False)),
            "trust_env": False,
            "local_address": clean_local,
        }
        if "cert" in kwargs and kwargs["cert"] is not None:
            tr_kwargs["cert"] = kwargs["cert"]
        if "limits" in kwargs and kwargs["limits"] is not None:
            tr_kwargs["limits"] = kwargs["limits"]
        kwargs["transport"] = httpx.HTTPTransport(**tr_kwargs)
    # Direct policy: ambient HTTP(S)_PROXY/ALL_PROXY env vars must never hijack direct downloads (explicit trust_env=True wins)
    kwargs.setdefault("trust_env", False)
    return configure_client_tcp_nodelay(httpx.Client(**kwargs), enable_fast_backend=True, block_internal_ips=block_internal)


def extract_probe_info(resp: httpx.Response) -> dict[str, Any]:
    """Normalize HTTP response headers into a probe metadata dictionary."""
    ctype = (resp.headers.get("content-type") or "").split(";")[0].strip().lower()
    cdisp = resp.headers.get("content-disposition") or ""
    clen = 0
    content_range = resp.headers.get("content-range") or ""
    if "/" in content_range:
        total_part = content_range.rsplit("/", 1)[-1].strip()
        if total_part.isdigit():
            clen = int(total_part)
    if clen == 0 and resp.status_code != 206 and not content_range:
        raw_len = resp.headers.get("content-length") or ""
        if raw_len.isdigit():
            clen = int(raw_len)
    accept_ranges = (resp.headers.get("accept-ranges") or "").lower()
    supports_range = (
        ("bytes" in accept_ranges or (resp.status_code == 206 and bool(content_range)))
        and resp.status_code < 400
    )
    resolved_url = str(resp.url)
    cd_name = parse_content_disposition(cdisp)
    filename = cd_name or filename_from_url(resolved_url, ctype)
    is_attachment = "attachment" in cdisp.lower()
    return {
        "status_code": resp.status_code,
        "resolved_url": resolved_url,
        "content_type": ctype,
        "content_length": clen,
        "supports_range": supports_range,
        "filename": filename,
        "has_content_disposition": bool(cd_name),
        "is_attachment": is_attachment,
        "is_html": ctype in ("text/html", "application/xhtml+xml"),
        "etag": (resp.headers.get("etag") or "").strip(),
        "last_modified": (resp.headers.get("last-modified") or "").strip(),
    }


_MULTI_LABEL_TLDS = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.au", "net.au", "org.au",
    "co.jp", "ne.jp", "or.jp",
    "com.br", "net.br", "org.br",
    "co.nz", "org.nz",
    "co.za", "co.in", "co.ke", "co.kr", "co.id", "co.th", "co.il",
    "com.cn", "com.tw", "com.hk", "com.sg",
    "com.mx", "com.ar", "com.tr", "com.ua", "com.pl",
    "com.es", "com.my", "com.ph", "com.vn", "com.co", "com.pe", "com.ve",
    "com.eg", "com.ng", "com.pk", "com.sa", "com.kw",
    "us.to",
    # Shared multi-tenant hosting suffixes: never widen host-only cookies across tenants
    "github.io", "amazonaws.com", "herokuapp.com", "pages.dev", "netlify.app",
    "vercel.app", "workers.dev", "r2.dev", "azurewebsites.net", "appspot.com",
    "cloudfront.net", "web.app", "firebaseapp.com", "fly.dev", "onrender.com",
})


def _cookie_eff_request_host(hostname: str) -> str:
    """Normalize a URL hostname identically to `http.cookiejar.eff_request_host` (`localhost.local`, `[::1].local`)."""
    host = (hostname or "").strip().lower().rstrip(".")
    if not host:
        return ""
    raw = host.strip("[]")
    try:
        ip = ipaddress.ip_address(raw)
        if isinstance(ip, ipaddress.IPv6Address):
            return f"[{raw}].local" if "." not in raw else f"[{raw}]"
        return raw
    except ValueError:
        pass
    if "." not in host:
        return f"{host}.local"
    return host


def _cookie_scope_domain(hostname: str) -> str:
    """Derive a safe cookie domain so host-minted cookies survive same-site subdomain 302 redirects."""
    host = (hostname or "").strip().lower().rstrip(".")
    if not host:
        return ""
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        if isinstance(ip, ipaddress.IPv6Address):
            raw_v6 = host.strip("[]")
            return f"[{raw_v6}].local" if "." not in raw_v6 else f"[{raw_v6}]"
        return host
    except ValueError:
        pass
    if "." not in host:
        return f"{host}.local"
    if host in _MULTI_LABEL_TLDS:
        return host
    parts = host.split(".")
    if len(parts) <= 2:
        return f".{host}"
    last2 = ".".join(parts[-2:])
    if last2 == "amazonaws.com":
        return host
    if last2 in _MULTI_LABEL_TLDS:
        return f".{'.'.join(parts[-3:])}" if len(parts) >= 3 else host
    return f".{last2}"


def merge_cookie_header_into_jar(
    headers: dict[str, str] | None,
    cookies: Any,
    url: str,
) -> tuple[dict[str, str], httpx.Cookies | None]:
    """Move any explicit `Cookie` header into an `httpx.Cookies` jar so httpx preserves it on 302 redirects.

    httpx drops raw `Cookie` headers during redirect handling (`Client._redirect_headers`) and only
    forwards cookies stored in `client.cookies`. Scoping parsed cookies to the URL's registrable
    site domain lets session tokens follow CDN subdomain redirects without leaking cross-origin.
    """
    hdrs = dict(headers or {})
    cookie_key = next((k for k in hdrs if k.lower() == "cookie"), None)
    raw_cookie = (hdrs.get(cookie_key) or "").strip() if cookie_key else ""
    if not raw_cookie:
        return hdrs, cookies

    hdrs.pop(cookie_key, None)  # type: ignore[arg-type]
    merged = httpx.Cookies()
    if cookies is not None:
        try:
            merged.update(cookies)
        except Exception:
            jar = getattr(cookies, "jar", cookies)
            try:
                for ck in jar:
                    merged.jar.set_cookie(ck)
            except Exception:
                pass

    parsed_url = urlparse(url)
    host = (parsed_url.hostname or "").lower()
    is_https = parsed_url.scheme.lower() == "https"
    dom = _cookie_scope_domain(host)
    for part in raw_cookie.split(";"):
        piece = part.strip()
        if not piece or "=" not in piece:
            continue
        k, v = piece.split("=", 1)
        k = k.strip()
        v = v.strip()
        if k:
            # Evict conflicting host-only or subdomain cookies with the same name for `host` so stale
            # desktop browser cookies (e.g. old cf_clearance) never duplicate alongside fresh capture cookies.
            if host:
                eff_h = _cookie_eff_request_host(host)
                to_clear: list[tuple[str, str, str]] = []
                try:
                    for existing in list(merged.jar):
                        if getattr(existing, "name", "") != k:
                            continue
                        ex_dom = (getattr(existing, "domain", "") or "").lower()
                        ex_bare = ex_dom.lstrip(".")
                        if ex_bare and (host == ex_bare or eff_h == ex_bare or host.endswith("." + ex_bare)):
                            to_clear.append((existing.domain, existing.path or "/", existing.name))
                    for c_dom, c_path, c_name in to_clear:
                        try:
                            merged.jar.clear(c_dom, c_path, c_name)
                        except KeyError:
                            pass
                except Exception:
                    pass
            merged.jar.set_cookie(
                http.cookiejar.Cookie(
                    version=0,
                    name=k,
                    value=v,
                    port=None,
                    port_specified=False,
                    domain=dom,
                    domain_specified=bool(dom),
                    domain_initial_dot=dom.startswith("."),
                    path="/",
                    path_specified=True,
                    secure=is_https,
                    expires=None,
                    discard=True,
                    comment=None,
                    comment_url=None,
                    rest={"HttpOnly": None},
                    rfc2109=False,
                )
            )
    return hdrs, merged


def has_curl_cffi() -> bool:
    """Return True when the `curl_cffi` browser-TLS impersonation library is importable."""
    try:
        import curl_cffi  # type: ignore[import-not-found]
        from curl_cffi import requests as _cr  # type: ignore[import-not-found]

        return curl_cffi is not None and _cr is not None
    except Exception:
        return False


class _CurlCffiStreamControl:
    """Expose `_stop_check` and `_stall_timeout_fn` on `_CurlCffiStreamResponse.extensions['network_stream']`."""

    __slots__ = ("_stop_check", "_stall_timeout_fn")

    def __init__(self) -> None:
        self._stop_check: Callable[[], bool] | None = None
        self._stall_timeout_fn: Callable[[], float] | None = None


_CFFI_WD_LOCK = threading.Lock()
_CFFI_WD_STREAMS: set["_CurlCffiStreamResponse"] = set()
_CFFI_WD_THREAD: threading.Thread | None = None


def _cffi_watchdog_loop() -> None:
    global _CFFI_WD_THREAD
    while True:
        time.sleep(0.2)
        with _CFFI_WD_LOCK:
            if not _CFFI_WD_STREAMS:
                _CFFI_WD_THREAD = None
                return
            snapshot = list(_CFFI_WD_STREAMS)
        now = time.monotonic()
        for st in snapshot:
            ctrl = st._ctrl
            stop_fn = ctrl._stop_check
            stall_fn = ctrl._stall_timeout_fn
            try:
                if stop_fn is not None and stop_fn():
                    st._abort_from_watchdog("Transfer stopped")
                    continue
            except Exception:
                pass
            if stall_fn is not None and st._in_read:
                try:
                    lim = float(stall_fn())
                    if lim > 0.0 and (now - st._last_chunk_ts) >= lim:
                        st._abort_from_watchdog("Read stalled")
                except Exception:
                    pass


def _register_cffi_stream_watchdog(stream_obj: "_CurlCffiStreamResponse") -> None:
    global _CFFI_WD_THREAD
    with _CFFI_WD_LOCK:
        _CFFI_WD_STREAMS.add(stream_obj)
        if _CFFI_WD_THREAD is None or not _CFFI_WD_THREAD.is_alive():
            _CFFI_WD_THREAD = threading.Thread(target=_cffi_watchdog_loop, name="aether-cffi-wd", daemon=True)
            _CFFI_WD_THREAD.start()


def _unregister_cffi_stream_watchdog(stream_obj: "_CurlCffiStreamResponse") -> None:
    with _CFFI_WD_LOCK:
        _CFFI_WD_STREAMS.discard(stream_obj)


class _CurlCffiStreamResponse:
    """Thin `httpx.Response`-compatible streaming wrapper around a `curl_cffi` response."""

    def __init__(
        self,
        raw_resp: Any,
        final_url: str,
        *,
        on_close: Callable[[], None] | None = None,
    ) -> None:
        self._raw = raw_resp
        self._on_close = on_close
        self.status_code: int = int(getattr(raw_resp, "status_code", 0) or 0)
        self.url: str = str(getattr(raw_resp, "url", "") or final_url)
        raw_hdrs = getattr(raw_resp, "headers", None) or {}
        try:
            items = list(raw_hdrs.items())
        except Exception:
            items = []
        self.headers: httpx.Headers = httpx.Headers(items)
        self._ctrl = _CurlCffiStreamControl()
        self.extensions: dict[str, Any] = {"network_stream": self._ctrl}
        self._state_lock = threading.Lock()
        self._closed: bool = False
        self._aborted_reason: str = ""
        self._last_chunk_ts: float = time.monotonic()
        self._in_read: bool = False

    def _get_aborted_reason(self) -> str:
        with self._state_lock:
            return self._aborted_reason

    def _abort_from_watchdog(self, reason: str) -> None:
        # Cooperative abort only: never call self._raw.close() from the watchdog thread
        # while the worker thread may be executing inside libcurl's next(raw_it).
        with self._state_lock:
            if self._closed or self._aborted_reason:
                return
            self._aborted_reason = reason

    def iter_bytes(self, chunk_size: int | None = None):
        ctrl = self._ctrl
        watching = ctrl._stop_check is not None or ctrl._stall_timeout_fn is not None
        self._last_chunk_ts = time.monotonic()
        if watching:
            _register_cffi_stream_watchdog(self)
        try:
            raw_it = iter(self._raw.iter_content())
            while True:
                aborted = self._get_aborted_reason()
                if aborted:
                    raise httpx.ReadTimeout(aborted)
                if ctrl._stop_check is not None and ctrl._stop_check():
                    raise httpx.ReadTimeout("Transfer stopped")
                self._last_chunk_ts = time.monotonic()
                self._in_read = True
                try:
                    chunk = next(raw_it)
                except StopIteration:
                    self._in_read = False
                    break
                finally:
                    self._in_read = False
                aborted = self._get_aborted_reason()
                if aborted:
                    raise httpx.ReadTimeout(aborted)
                if ctrl._stop_check is not None and ctrl._stop_check():
                    raise httpx.ReadTimeout("Transfer stopped")
                if chunk:
                    yield chunk
            aborted = self._get_aborted_reason()
            if aborted:
                raise httpx.ReadTimeout(aborted)
        except httpx.HTTPError:
            raise
        except Exception as exc:
            aborted = self._get_aborted_reason()
            if aborted:
                raise httpx.ReadTimeout(aborted) from None
            raise _map_cffi_exception(exc) from exc
        finally:
            self._in_read = False
            if watching:
                _unregister_cffi_stream_watchdog(self)

    def iter_raw(self, chunk_size: int | None = None):
        return self.iter_bytes(chunk_size=chunk_size)

    def read(self) -> bytes:
        try:
            return b"".join(self.iter_bytes())
        except Exception:
            return b""

    def close(self) -> None:
        with self._state_lock:
            if self._closed:
                return
            self._closed = True
        _unregister_cffi_stream_watchdog(self)
        close_fn = getattr(self._raw, "close", None)
        if callable(close_fn):
            try:
                close_fn()
            except Exception:
                pass
        cb = self._on_close
        self._on_close = None
        if callable(cb):
            try:
                cb()
            except Exception:
                pass

    def __enter__(self) -> "_CurlCffiStreamResponse":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()


def _map_cffi_exception(exc: Exception) -> Exception:
    """Translate `curl_cffi` transport/timeout errors into matching `httpx` exceptions."""
    if isinstance(exc, (LoopbackRedirectBlocked, httpx.HTTPError)):
        return exc
    msg = str(exc)
    low = msg.lower()
    cls_name = type(exc).__name__.lower()
    if "proxy" in cls_name or (
        "proxy" in low
        and any(tok in low for tok in ("407", "auth", "connect", "tunnel", "resolve", "handshake", "socks"))
    ):
        return httpx.ProxyError(msg)
    if "timeout" in cls_name or "timed out" in low or "operation timed out" in low:
        if "connect" in low:
            return httpx.ConnectTimeout(msg)
        return httpx.ReadTimeout(msg)
    if "connect" in cls_name or "could not resolve" in low or "failed to connect" in low or "ssl" in low:
        return httpx.ConnectError(msg)
    return httpx.RemoteProtocolError(msg)


def _url_origin_tuple(url: str) -> tuple[str, str, int]:
    p = urlparse(url or "")
    scheme = (p.scheme or "").lower()
    host = (p.hostname or "").lower()
    try:
        port = int(p.port) if p.port is not None else (443 if scheme == "https" else 80)
    except ValueError:
        port = 443 if scheme == "https" else 80
    return (scheme, host, port)


_NAV_ONLY_HEADER_KEYS: frozenset[str] = frozenset({
    "sec-fetch-user",
    "upgrade-insecure-requests",
    "sec-fetch-mode",
    "sec-fetch-dest",
})

_CFFI_NAV_SUPPRESS_HEADERS: tuple[str, ...] = (
    "Sec-Fetch-User",
    "Upgrade-Insecure-Requests",
    "Sec-Fetch-Mode",
    "Sec-Fetch-Dest",
    "Cache-Control",
)


def _compute_sec_fetch_site(target_url: str, referer: str) -> str:
    """Compute realistic Chromium Sec-Fetch-Site ('same-origin' / 'same-site' / 'cross-site' / 'none')."""
    ref = str(referer or "").strip()
    if not ref:
        return "none"
    t_orig = _url_origin_tuple(target_url)
    r_orig = _url_origin_tuple(ref)
    if not t_orig[1] or not r_orig[1]:
        return "none"
    if t_orig == r_orig:
        return "same-origin"
    t_scope = _cookie_scope_domain(t_orig[1]).lstrip(".")
    r_scope = _cookie_scope_domain(r_orig[1]).lstrip(".")
    if t_scope and t_scope == r_scope and (t_orig[0] == r_orig[0] or t_orig[0] == "https"):
        return "same-site"
    return "cross-site"

_CFFI_CONFLICT_CH_KEYS: frozenset[str] = frozenset({
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
})


def _strip_nav_headers(headers: dict[str, str]) -> dict[str, str]:
    return {k: v for k, v in headers.items() if k.lower() not in _NAV_ONLY_HEADER_KEYS}


def _extract_jar_cookie_header(jar_obj: Any, url: str) -> str:
    """Build a Cookie header for `url` from an `httpx.Cookies` / `CookieJar` / `curl_cffi` cookie jar."""
    if jar_obj is None:
        return ""
    jar = getattr(jar_obj, "jar", jar_obj)
    p = urlparse(url or "")
    raw_host = (p.hostname or "").lower()
    req_host = _cookie_eff_request_host(raw_host)
    req_path = p.path or "/"
    is_https = (p.scheme or "").lower() == "https"
    now = time.time()
    pairs: list[str] = []
    seen: set[str] = set()
    try:
        for ck in jar:
            name = str(getattr(ck, "name", "") or "")
            if not name or name in seen:
                continue
            exp = getattr(ck, "expires", None)
            if exp is not None and exp < now:
                continue
            if getattr(ck, "secure", False) and not is_https:
                continue
            raw_dom = (getattr(ck, "domain", "") or "").lower()
            dom = raw_dom.lstrip(".")
            if not dom:
                continue
            is_sub = raw_dom.startswith(".") or bool(getattr(ck, "domain_initial_dot", False))
            if is_sub:
                if req_host != dom and not req_host.endswith("." + dom):
                    continue
            else:
                if req_host != dom and (not raw_host or raw_host != dom):
                    continue
            cpath = getattr(ck, "path", "/") or "/"
            if cpath != "/" and not (
                req_path == cpath
                or (cpath.endswith("/") and req_path.startswith(cpath))
                or req_path.startswith(cpath + "/")
            ):
                continue
            seen.add(name)
            pairs.append(f"{name}={getattr(ck, 'value', '') or ''}")
    except Exception:
        return ""
    return "; ".join(pairs)


def _derive_chrome_client_hints(user_agent: str) -> dict[str, str]:
    """Derive matching Sec-CH-UA* headers for a real captured Chromium User-Agent so curl_cffi
    does not auto-inject contradicting chrome154/macOS Client Hints alongside a Linux/Windows UA."""
    ua = str(user_agent or "")
    m = re.search(r"(?:Chrome|Chromium|Edg)/(\d+)", ua)
    if not m:
        return {}
    major = m.group(1)
    if "Edg/" in ua:
        ch_ua = f'"Chromium";v="{major}", "Microsoft Edge";v="{major}", "Not_A Brand";v="24"'
    else:
        ch_ua = f'"Chromium";v="{major}", "Google Chrome";v="{major}", "Not_A Brand";v="24"'
    low = ua.lower()
    if "windows" in low:
        plat = '"Windows"'
    elif "mac os x" in low or "macintosh" in low:
        plat = '"macOS"'
    elif "android" in low:
        plat = '"Android"'
    elif "linux" in low or "x11" in low:
        plat = '"Linux"'
    else:
        plat = '"Linux"'
    return {
        "Sec-CH-UA": ch_ua,
        "Sec-CH-UA-Mobile": "?1" if "mobile" in low else "?0",
        "Sec-CH-UA-Platform": plat,
    }


def _infer_cffi_impersonate(user_agent: str | None) -> str:
    ua = str(user_agent or "")
    if ua and "Safari/" in ua and "Chrome/" not in ua and "Chromium/" not in ua and "Edg/" not in ua:
        return "safari"
    return "chrome"


_CFFI_XFERINFO_UNSUPPORTED_MODS: set[int] = set()


class CurlCffiHttpClient:
    """`httpx.Client`-compatible Chrome-TLS impersonation client backed by `curl_cffi.requests.Session`.

    Supports `head()`, `stream("GET", ...)`, redirect-hop SSRF validation (`LoopbackRedirectBlocked`),
    stall-only streaming timeouts (no hard wall-clock cutoff), `CurlShare` connection/DNS/TLS pooling,
    proxy/env isolation (`trust_env=False`), `local_address` binding, and strict cookie scoping.
    """

    def __init__(
        self,
        *,
        proxy_url: str | None = None,
        local_address: str | None = None,
        target_url: str = "",
        follow_redirects: bool = True,
        timeout: Any = 30.0,
        headers: dict[str, str] | None = None,
        cookies: Any = None,
        impersonate: str = "chrome",
    ) -> None:
        self._proxy_url = normalize_proxy_url(proxy_url)
        self._local_address = str(local_address or "").strip()
        self._target_url = str(target_url or "")
        self._follow_redirects = bool(follow_redirects)
        self.timeout: Any = timeout
        self._base_headers: dict[str, str] = dict(headers or {})
        self.cookies: httpx.Cookies = httpx.Cookies()
        if cookies is not None:
            self._merge_cookies(cookies)
        self._impersonate = impersonate
        self._lock = threading.Lock()
        self._sess: Any = None
        self._curl_share: Any = None
        self._owns_curl_share: bool = False
        self._cookies_synced_sig: Any = None
        self._in_flight: int = 0
        self._cancelled: bool = False
        self._closed: bool = False
        self._active_streams: set[_CurlCffiStreamResponse] = set()
        self._xferinfo_opts: tuple[Any, Any] | None = None
        self._cffi_mod_id: int = 0

    def cancel(self) -> None:
        """Cooperatively signal in-flight requests to abort between redirect hops without closing active libcurl handles."""
        with self._lock:
            self._cancelled = True
            streams = list(self._active_streams)
        for st in streams:
            st._abort_from_watchdog("Transfer stopped")

    def _should_abort_transfer(self) -> bool:
        with self._lock:
            if self._cancelled or self._closed:
                return True
            streams = list(self._active_streams)
        now = time.monotonic()
        for st in streams:
            if st._get_aborted_reason():
                return True
            ctrl = st._ctrl
            stop_fn = ctrl._stop_check
            if stop_fn is not None:
                try:
                    if stop_fn():
                        st._abort_from_watchdog("Transfer stopped")
                        return True
                except Exception:
                    pass
            stall_fn = ctrl._stall_timeout_fn
            if stall_fn is not None and st._in_read:
                try:
                    lim = float(stall_fn())
                    if lim > 0.0 and (now - st._last_chunk_ts) >= lim:
                        st._abort_from_watchdog("Read stalled")
                        return True
                except Exception:
                    pass
        return False

    def _xferinfo_callback(self, *_args: Any) -> int:
        """Best-effort libcurl XFERINFOFUNCTION returning non-zero to abort stalled/stopped transfers."""
        return 1 if self._should_abort_transfer() else 0

    def _merge_cookies(self, cookies: Any) -> None:
        try:
            self.cookies.update(cookies)
            self._cookies_synced_sig = None
            return
        except Exception:
            pass
        jar = getattr(cookies, "jar", cookies)
        try:
            for ck in jar:
                self.cookies.jar.set_cookie(ck)
            self._cookies_synced_sig = None
        except Exception:
            pass

    def _ensure_session(self) -> Any:
        with self._lock:
            if self._closed:
                raise httpx.ConnectError("CurlCffiHttpClient is closed")
            if self._sess is not None:
                return self._sess
        import curl_cffi  # type: ignore[import-not-found]
        from curl_cffi import requests as curl_requests  # type: ignore[import-not-found]

        opts: dict[Any, Any] = {}
        curl_opt_cls = getattr(curl_cffi, "CurlOpt", None)
        xferinfo_opts: tuple[Any, Any] | None = None
        cffi_mod_id = id(curl_cffi)
        if curl_opt_cls is not None:
            # CRITICAL: Set ECH='grease' so curl_cffi 0.17+ chrome/firefox impersonation keeps exact
            # Chrome TLS 1.3 ECH GREASE fingerprint WITHOUT issuing hanging DNS TYPE65 (HTTPS) queries!
            for opt_name, opt_val in (
                ("ECH", "grease"),
                ("BUFFERSIZE", 524288),
                ("TCP_NODELAY", 1),
                ("TCP_KEEPALIVE", 1),
                ("TCP_KEEPIDLE", 15),
                ("TCP_KEEPINTVL", 5),
                ("LOW_SPEED_LIMIT", 1),
                ("LOW_SPEED_TIME", 30),
                ("PROTOCOLS_STR", "http,https"),
                ("REDIR_PROTOCOLS_STR", "http,https"),
            ):
                opt_k = getattr(curl_opt_cls, opt_name, None)
                if opt_k is not None:
                    opts[opt_k] = opt_val
            if self._local_address and not self._proxy_url and not is_loopback_url(self._target_url):
                ipres_opt = getattr(curl_opt_cls, "IPRESOLVE", None)
                if ipres_opt is not None:
                    opts[ipres_opt] = 2 if ":" in self._local_address else 1
            xfer_opt = getattr(curl_opt_cls, "XFERINFOFUNCTION", None)
            noprog_opt = getattr(curl_opt_cls, "NOPROGRESS", None)
            if (
                xfer_opt is not None
                and noprog_opt is not None
                and cffi_mod_id not in _CFFI_XFERINFO_UNSUPPORTED_MODS
            ):
                opts[noprog_opt] = 0
                opts[xfer_opt] = self._xferinfo_callback
                xferinfo_opts = (xfer_opt, noprog_opt)

        share: Any = None
        owns_share = False
        if not self._proxy_url:
            share = _get_shared_direct_cffi_share(curl_cffi)
        else:
            curl_share_cls = getattr(curl_cffi, "CurlShare", None)
            if callable(curl_share_cls):
                try:
                    share = curl_share_cls(connect=False, dns=False, ssl_session=True)
                    owns_share = True
                except Exception:
                    share = None

        sess_kw: dict[str, Any] = {
            "impersonate": self._impersonate,
            "trust_env": False,
        }
        if opts:
            sess_kw["curl_options"] = opts
        if share is not None:
            sess_kw["curl_share"] = share

        def _drop_share() -> None:
            nonlocal share, owns_share
            sess_kw.pop("curl_share", None)
            if share is not None and owns_share:
                try:
                    share.close()
                except Exception:
                    pass
            share = None
            owns_share = False

        # Pop unsupported optional Session kwargs individually so `trust_env=False` is preserved
        # whenever only `curl_share` or `curl_options` is unsupported.
        sess: Any = None
        while True:
            try:
                sess = curl_requests.Session(**sess_kw)
                break
            except NotImplementedError:
                if xferinfo_opts is not None:
                    _CFFI_XFERINFO_UNSUPPORTED_MODS.add(cffi_mod_id)
                    opts.pop(xferinfo_opts[0], None)
                    opts.pop(xferinfo_opts[1], None)
                    xferinfo_opts = None
                    if not opts:
                        sess_kw.pop("curl_options", None)
                    continue
                raise
            except TypeError as sess_te:
                msg_te = str(sess_te)
                popped = False
                for opt_k in ("curl_share", "curl_options", "trust_env"):
                    if opt_k in sess_kw and opt_k in msg_te:
                        if opt_k == "curl_share":
                            _drop_share()
                        else:
                            sess_kw.pop(opt_k, None)
                            if opt_k == "curl_options":
                                xferinfo_opts = None
                        popped = True
                        break
                if not popped:
                    for opt_k in ("curl_share", "curl_options"):
                        if opt_k in sess_kw:
                            if opt_k == "curl_share":
                                _drop_share()
                            else:
                                sess_kw.pop(opt_k, None)
                                xferinfo_opts = None
                            popped = True
                            break
                if not popped:
                    if "trust_env" in sess_kw:
                        sess_kw.pop("trust_env", None)
                        continue
                    raise

        with self._lock:
            if self._closed:
                self._close_handles(sess, share if owns_share else None)
                raise httpx.ConnectError("CurlCffiHttpClient is closed")
            if self._sess is not None:
                self._close_handles(sess, share if owns_share else None)
                return self._sess
            self._sess = sess
            self._curl_share = share
            self._owns_curl_share = owns_share
            self._xferinfo_opts = xferinfo_opts
            self._cffi_mod_id = cffi_mod_id
            return sess

    @staticmethod
    def _close_handles(sess: Any, share: Any) -> None:
        if sess is not None:
            close_fn = getattr(sess, "close", None)
            if callable(close_fn):
                try:
                    close_fn()
                except Exception:
                    pass
        if share is not None:
            s_close = getattr(share, "close", None)
            if callable(s_close):
                try:
                    s_close()
                except Exception:
                    pass

    def _release_in_flight(self) -> None:
        sess_to_close: Any = None
        share_to_close: Any = None
        with self._lock:
            self._in_flight = max(0, self._in_flight - 1)
            if self._closed and self._in_flight == 0:
                sess_to_close = self._sess
                share_to_close = self._curl_share if self._owns_curl_share else None
                self._sess = None
                self._curl_share = None
                self._owns_curl_share = False
        if sess_to_close is not None or share_to_close is not None:
            self._close_handles(sess_to_close, share_to_close)

    def _timeout_parts(self) -> tuple[float, float]:
        t = self.timeout
        if isinstance(t, httpx.Timeout):
            conn = float(t.connect) if t.connect is not None else 10.0
            read = float(t.read) if t.read is not None else 30.0
            return (max(1.0, conn), max(5.0, read))
        if isinstance(t, (tuple, list)) and len(t) == 2:
            return (max(1.0, float(t[0])), max(5.0, float(t[1])))
        try:
            val = float(t)
            v = val if val > 0 else 30.0
            return (min(10.0, v), max(5.0, v))
        except (TypeError, ValueError):
            return (10.0, 30.0)

    def _sync_session_cookies(self, sess: Any, url: str) -> dict[str, str] | None:
        jar = getattr(self.cookies, "jar", self.cookies)
        now_ts = time.time()
        p_url = urlparse(url)
        u_https = p_url.scheme.lower() == "https"
        raw_u_host = (p_url.hostname or "").lower()
        u_host = _cookie_eff_request_host(raw_u_host)
        u_path = p_url.path or "/"
        set_fn = getattr(getattr(sess, "cookies", None), "set", None)
        if callable(set_fn):
            try:
                jar_items = list(jar)
                sig = tuple(
                    (
                        getattr(ck, "domain", "") or "",
                        getattr(ck, "path", "/") or "/",
                        getattr(ck, "name", "") or "",
                        getattr(ck, "value", "") or "",
                        bool(getattr(ck, "secure", False)),
                    )
                    for ck in jar_items
                )
                if sig == self._cookies_synced_sig:
                    return None
                clear_fn = getattr(getattr(sess, "cookies", None), "clear", None)
                if self._cookies_synced_sig is not None and callable(clear_fn):
                    try:
                        clear_fn()
                    except Exception:
                        pass
                for ck in jar_items:
                    exp = getattr(ck, "expires", None)
                    if exp is not None and exp < now_ts:
                        continue
                    is_sec = bool(getattr(ck, "secure", False))
                    dom_val = getattr(ck, "domain", "") or ""
                    path_val = getattr(ck, "path", "/") or "/"
                    try:
                        # Load Secure cookies into libcurl's jar with secure=True regardless of hop-0 scheme
                        # so libcurl enforces Secure on HTTP hops and still sends them after http->https redirects.
                        set_fn(ck.name, ck.value or "", domain=dom_val, path=path_val, secure=is_sec)
                    except TypeError:
                        # Do not insert Secure cookies without secure= support (prevents HTTPS->HTTP plaintext leak)
                        if is_sec:
                            continue
                        set_fn(ck.name, ck.value or "", domain=dom_val, path=path_val)
                self._cookies_synced_sig = sig
                return None
            except Exception:
                clear_fn = getattr(getattr(sess, "cookies", None), "clear", None)
                if callable(clear_fn):
                    try:
                        clear_fn()
                    except Exception:
                        pass
        matched: dict[str, str] = {}
        try:
            for ck in jar:
                exp = getattr(ck, "expires", None)
                if exp is not None and exp < now_ts:
                    continue
                if getattr(ck, "secure", False) and not u_https:
                    continue
                raw_dom = (getattr(ck, "domain", "") or "").lower()
                cdom = raw_dom.lstrip(".")
                if not cdom:
                    continue
                is_sub = raw_dom.startswith(".") or bool(getattr(ck, "domain_initial_dot", False))
                if is_sub:
                    if u_host != cdom and not u_host.endswith("." + cdom):
                        continue
                else:
                    if u_host != cdom and (not raw_u_host or raw_u_host != cdom):
                        continue
                cpath = getattr(ck, "path", "/") or "/"
                if cpath != "/" and not (u_path == cpath or u_path.startswith(cpath.rstrip("/") + "/")):
                    continue
                matched[ck.name] = ck.value or ""
        except Exception:
            pass
        return matched or None

    def _merge_headers(
        self,
        extra: dict[str, str] | None,
        *,
        method: str = "GET",
        url: str = "",
        stream: bool = False,
    ) -> dict[str, Any]:
        merged = dict(self._base_headers)
        if extra:
            lower_map = {k.lower(): k for k in merged}
            for k, v in extra.items():
                prev = lower_map.get(k.lower())
                if prev and prev != k:
                    del merged[prev]
                merged[k] = v
                lower_map[k.lower()] = k
        has_range = any(k.lower() == "range" for k in merged)
        is_head_or_range = method.upper() == "HEAD" or has_range
        cleaned: dict[str, Any] = {}
        for k, v in merged.items():
            kl = k.lower()
            if is_head_or_range and kl in _NAV_ONLY_HEADER_KEYS:
                continue
            sv = str(v)
            if kl == "user-agent" and "HeadlessChrome/" in sv:
                sv = sv.replace("HeadlessChrome/", "Chrome/")
            elif kl == "sec-ch-ua" and "HeadlessChrome" in sv:
                sv = sv.replace("HeadlessChrome", "Google Chrome")
            cleaned[k] = sv

        low_keys = {k.lower(): k for k in cleaned}
        # Never let curl_cffi's default_headers=True inject contradictory Sec-Fetch-Site: none alongside Referer!
        ref_key = low_keys.get("referer")
        if ref_key and "sec-fetch-site" not in low_keys and url:
            cleaned["Sec-Fetch-Site"] = _compute_sec_fetch_site(url, str(cleaned[ref_key]))
            low_keys["sec-fetch-site"] = "Sec-Fetch-Site"
        # Explicitly enforce identity encoding on binary streams so default_headers never re-adds gzip/br/zstd.
        if stream and "accept-encoding" not in low_keys:
            cleaned["Accept-Encoding"] = "identity"
            low_keys["accept-encoding"] = "Accept-Encoding"
        # Suppress curl_cffi's default navigation headers on HEAD and Range requests via None values.
        if is_head_or_range:
            for sup_h in _CFFI_NAV_SUPPRESS_HEADERS:
                if sup_h.lower() not in low_keys:
                    cleaned[sup_h] = None
                    low_keys[sup_h.lower()] = sup_h

        # Keep User-Agent and Sec-CH-UA* 100% consistent under curl_cffi Chrome impersonation:
        # if User-Agent is our generic default (without real browser Client Hints), let curl_cffi
        # emit its own matching User-Agent + Sec-CH-UA*. If a real Chromium UA was supplied
        # without Sec-CH-UA*, synthesize matching Client Hints so curl_cffi never injects contradicting
        # macOS hints alongside a Linux/Windows Chrome UA.
        if str(self._impersonate or "").lower().startswith("chrome"):
            ua_key = low_keys.get("user-agent")
            has_ch = "sec-ch-ua" in low_keys
            if ua_key and not has_ch:
                ua_val = str(cleaned[ua_key])
                if ua_val == USER_AGENT:
                    del cleaned[ua_key]
                else:
                    derived = _derive_chrome_client_hints(ua_val)
                    for ck, cv in derived.items():
                        if ck.lower() not in low_keys:
                            cleaned[ck] = cv
        return cleaned

    def _send_with_redirects(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        stream: bool = False,
    ) -> _CurlCffiStreamResponse:
        sess = self._ensure_session()
        with self._lock:
            if self._closed:
                raise httpx.ConnectError("CurlCffiHttpClient is closed")
            if self._cancelled:
                raise httpx.ReadTimeout("Transfer stopped")
            self._in_flight += 1
        returned_stream = False
        try:
            merged_hdrs = self._merge_headers(headers, method=method, url=url, stream=stream)
            # Separate None suppression sentinels before cookie merge, then reattach
            suppressed_hdrs = {k: None for k, v in merged_hdrs.items() if v is None}
            str_hdrs = {k: str(v) for k, v in merged_hdrs.items() if v is not None}
            req_hdrs, merged_jar = merge_cookie_header_into_jar(str_hdrs, self.cookies, url)
            if merged_jar is not None and merged_jar is not self.cookies:
                self._merge_cookies(merged_jar)
            cur_u = url
            remote_origin = not is_internal_url(url)
            cur_method = method.upper()
            cur_hdrs: dict[str, Any] = dict(req_hdrs)
            cur_hdrs.update(suppressed_hdrs)
            max_hops = 11 if self._follow_redirects else 1

            if remote_origin and urlparse(url).scheme.lower() not in ("http", "https"):
                raise httpx.UnsupportedProtocol(f"Unsupported URL scheme: {urlparse(url).scheme!r}")
            for _hop in range(max_hops):
                with self._lock:
                    if self._cancelled:
                        raise httpx.ReadTimeout("Transfer stopped")
                if urlparse(cur_u).scheme.lower() not in ("http", "https"):
                    raise httpx.UnsupportedProtocol(f"Unsupported URL scheme: {urlparse(cur_u).scheme!r}")
                if remote_origin and is_internal_url(cur_u):
                    raise LoopbackRedirectBlocked("Blocked redirect from a remote URL to a loopback or internal network address")
                extra_ck = self._sync_session_cookies(sess, cur_u)
                conn_s, read_s = self._timeout_parts()
                read_s = min(read_s, 30.0)
                # curl_cffi natively maps tuple timeout=(conn, read) + stream=True to CONNECTTIMEOUT_MS +
                # LOW_SPEED_LIMIT=1 + LOW_SPEED_TIME (no hard wall-clock TIMEOUT_MS cutoff!).
                kw: dict[str, Any] = {
                    "headers": cur_hdrs,
                    "stream": stream,
                    "timeout": (conn_s, read_s),
                    "allow_redirects": False,
                }
                if extra_ck:
                    kw["cookies"] = extra_ck
                # Avoid libcurl auto-injecting Accept-Encoding: gzip/br on binary streams or identity requests
                ae_val = next((str(v) for k, v in cur_hdrs.items() if k.lower() == "accept-encoding" and v is not None), "")
                if stream or ae_val.strip().lower() == "identity":
                    kw["accept_encoding"] = None
                if stream:
                    kw["stream_buffer_chunks"] = 32
                if self._local_address and not self._proxy_url and not is_loopback_url(cur_u):
                    if self._local_address not in ("0.0.0.0", "::"):
                        kw["interface"] = self._local_address
                if self._proxy_url and not is_loopback_url(cur_u):
                    kw["proxies"] = {"http": self._proxy_url, "https": self._proxy_url}
                else:
                    kw["proxies"] = {"http": None, "https": None}

                fn = getattr(sess, cur_method.lower(), None)
                if not callable(fn):
                    fn = lambda target, **k: sess.request(cur_method, target, **k)
                try:
                    kw_cur = dict(kw)
                    while True:
                        try:
                            raw = fn(cur_u, **kw_cur)
                            break
                        except NotImplementedError:
                            if self._xferinfo_opts is not None:
                                xfer_k, noprog_k = self._xferinfo_opts
                                if self._cffi_mod_id:
                                    _CFFI_XFERINFO_UNSUPPORTED_MODS.add(self._cffi_mod_id)
                                sess_opts = getattr(sess, "curl_options", None)
                                if isinstance(sess_opts, dict):
                                    sess_opts.pop(xfer_k, None)
                                    sess_opts.pop(noprog_k, None)
                                self._xferinfo_opts = None
                                continue
                            raise
                        except TypeError as te:
                            # Older curl_cffi versions or mocks may not accept stream_buffer_chunks / accept_encoding
                            msg_te = str(te)
                            changed = False
                            for opt_kw in ("stream_buffer_chunks", "accept_encoding"):
                                if opt_kw in kw_cur and opt_kw in msg_te:
                                    kw_cur.pop(opt_kw, None)
                                    changed = True
                                    break
                            if not changed:
                                raise
                except Exception as exc:
                    raise _map_cffi_exception(exc) from exc

                final_u = str(getattr(raw, "url", "") or cur_u)
                if remote_origin and final_u and is_internal_url(final_u):
                    try:
                        raw.close()
                    except Exception:
                        pass
                    raise LoopbackRedirectBlocked("Blocked redirect from a remote URL to a loopback or internal network address")

                # Sync any Set-Cookie learned by curl_cffi Session back into self.cookies
                sess_cks = getattr(sess, "cookies", None)
                if sess_cks is not None:
                    try:
                        s_jar = getattr(sess_cks, "jar", sess_cks)
                        for sck in s_jar:
                            self.cookies.jar.set_cookie(sck)
                    except Exception:
                        pass

                sc = int(getattr(raw, "status_code", 0) or 0)
                raw_hdrs_obj = getattr(raw, "headers", None) or {}
                try:
                    norm_hdrs = httpx.Headers(list(raw_hdrs_obj.items()))
                except Exception:
                    norm_hdrs = httpx.Headers()
                loc = norm_hdrs.get("location") or ""
                if self._follow_redirects and sc in (301, 302, 303, 307, 308) and loc:
                    next_u = urljoin(cur_u, str(loc).strip())
                    try:
                        raw.close()
                    except Exception:
                        pass
                    if urlparse(next_u).scheme.lower() not in ("http", "https"):
                        raise httpx.UnsupportedProtocol(
                            f"Blocked redirect to unsupported URL scheme: {urlparse(next_u).scheme!r}"
                        )
                    if remote_origin and is_internal_url(next_u):
                        raise LoopbackRedirectBlocked("Blocked redirect from a remote URL to a loopback or internal network address")
                    # Drop sensitive Authorization on any origin change and update Sec-Fetch-Site coherently
                    if _url_origin_tuple(next_u) != _url_origin_tuple(cur_u):
                        cur_hdrs = {k: v for k, v in cur_hdrs.items() if k.lower() != "authorization"}
                        ref_k = next((k for k in cur_hdrs if k.lower() == "referer" and cur_hdrs[k]), None)
                        sfs_k = next((k for k in cur_hdrs if k.lower() == "sec-fetch-site"), None)
                        if ref_k and sfs_k:
                            cur_hdrs[sfs_k] = _compute_sec_fetch_site(next_u, str(cur_hdrs[ref_k]))
                    if sc == 303 and cur_method != "HEAD":
                        cur_method = "GET"
                    cur_u = next_u
                    continue

                if stream:
                    returned_stream = True
                    st_holder: list[_CurlCffiStreamResponse] = []

                    def _on_stream_close() -> None:
                        if st_holder:
                            with self._lock:
                                self._active_streams.discard(st_holder[0])
                        self._release_in_flight()

                    stream_resp = _CurlCffiStreamResponse(raw, final_u, on_close=_on_stream_close)
                    st_holder.append(stream_resp)
                    with self._lock:
                        self._active_streams.add(stream_resp)
                    return stream_resp
                return _CurlCffiStreamResponse(raw, final_u)

            raise httpx.TooManyRedirects(f"Exceeded redirect limit for {url}")
        finally:
            if not returned_stream:
                self._release_in_flight()

    def head(self, url: str, headers: dict[str, str] | None = None) -> _CurlCffiStreamResponse:
        resp = self._send_with_redirects("HEAD", url, headers=headers, stream=False)
        resp.close()
        return resp

    def stream(self, method: str, url: str, headers: dict[str, str] | None = None) -> _CurlCffiStreamResponse:
        return self._send_with_redirects(method, url, headers=headers, stream=True)

    def close(self) -> None:
        sess_to_close: Any = None
        share_to_close: Any = None
        with self._lock:
            if self._closed:
                return
            self._closed = True
            if self._in_flight == 0:
                sess_to_close = self._sess
                share_to_close = self._curl_share if self._owns_curl_share else None
                self._sess = None
                self._curl_share = None
                self._owns_curl_share = False
        if sess_to_close is not None or share_to_close is not None:
            self._close_handles(sess_to_close, share_to_close)

    def __enter__(self) -> "CurlCffiHttpClient":
        self._ensure_session()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()


def make_cffi_http_client(
    *,
    proxy_url: str | None = None,
    local_address: str | None = None,
    target_url: str = "",
    follow_redirects: bool = True,
    timeout: Any = 30.0,
    headers: dict[str, str] | None = None,
    cookies: Any = None,
    impersonate: str = "chrome",
    **_ignored: Any,
) -> CurlCffiHttpClient:
    """Create a `CurlCffiHttpClient` matching `make_http_client()`'s call signature."""
    return CurlCffiHttpClient(
        proxy_url=proxy_url,
        local_address=local_address,
        target_url=target_url,
        follow_redirects=follow_redirects,
        timeout=timeout,
        headers=headers,
        cookies=cookies,
        impersonate=impersonate,
    )


def probe_http(
    url: str,
    extra_headers: dict[str, str] | None = None,
    user_agent: str | None = None,
    cookies: Any = None,
    client: httpx.Client | None = None,
    proxy_url: str | None = None,
    local_address: str | None = None,
    allow_cffi_fallback: bool = False,
    prefer_cffi: bool = False,
) -> dict[str, Any]:
    """Perform fast HEAD (with Range GET & Referer fallback) probe to inspect headers."""
    base_headers: dict[str, str] = {
        "User-Agent": user_agent or USER_AGENT,
        "Accept-Encoding": "identity",
    }
    if extra_headers:
        lower_existing = {k.lower(): k for k in base_headers}
        for k, v in extra_headers.items():
            prev_k = lower_existing.get(k.lower())
            if prev_k and prev_k != k:
                del base_headers[prev_k]
            base_headers[k] = v
            lower_existing[k.lower()] = k
    base_headers = _strip_nav_headers(base_headers)
    has_referer = any(k.lower() == "referer" for k in base_headers)
    req_base_headers, merged_cookies = merge_cookie_header_into_jar(base_headers, cookies, url)

    def _attach_redirect_cookies(cli_obj: Any, probe_res: dict[str, Any]) -> dict[str, Any]:
        res_u = str(probe_res.get("resolved_url") or url)
        ck_hdr = _extract_jar_cookie_header(getattr(cli_obj, "cookies", None), res_u)
        if ck_hdr:
            probe_res["resolved_cookie_header"] = ck_hdr
        return probe_res

    def _run_probe(cli: Any, per_req_base: dict[str, str]) -> dict[str, Any]:
        resp: Any = None
        try:
            resp = cli.head(url, headers=per_req_base or None)
            if resp.status_code == 403 and not has_referer:
                ref_h = dict(per_req_base)
                ref_h["Referer"] = origin_referer(url)
                resp = cli.head(url, headers=ref_h)
            if resp.status_code in (400, 403, 404, 405, 500, 501, 502, 503):
                resp = None
        except (LoopbackRedirectBlocked, httpx.ConnectTimeout, httpx.ConnectError, httpx.ProxyError):
            raise
        except httpx.HTTPError:
            resp = None

        if resp is None:
            req_hdrs = dict(per_req_base)
            req_hdrs["Range"] = "bytes=0-0"
            if not has_referer:
                req_hdrs["Referer"] = origin_referer(url)
            with cli.stream("GET", url, headers=req_hdrs) as stream_resp:
                if stream_resp.status_code not in (400, 403, 405, 416, 501, 503):
                    info = extract_probe_info(stream_resp)
                    if stream_resp.status_code == 206:
                        # Drain the single Range byte so httpcore/CurlShare keeps the warm TCP+TLS socket pooled!
                        try:
                            stream_resp.read()
                        except Exception:
                            pass
                    elif stream_resp.status_code == 200:
                        # Server ignored explicit Range: bytes=0-0 and returned full 200 OK
                        info["supports_range"] = False
                    return _attach_redirect_cookies(cli, info)
            # Plain streaming GET fallback when server rejects both HEAD and Range
            plain_hdrs = dict(per_req_base)
            if not has_referer:
                plain_hdrs["Referer"] = origin_referer(url)
            with cli.stream("GET", url, headers=plain_hdrs) as plain_resp:
                if plain_resp.status_code != 403 or has_referer:
                    return _attach_redirect_cookies(cli, extract_probe_info(plain_resp))
            # Retry plain GET once without our synthetic origin Referer for strict anti-referer hosts
            with cli.stream("GET", url, headers=per_req_base or None) as noref_resp:
                return _attach_redirect_cookies(cli, extract_probe_info(noref_resp))

        head_info = extract_probe_info(resp)
        head_ar = (resp.headers.get("accept-ranges") or "").lower()
        need_range_check = (
            200 <= resp.status_code < 300
            and not head_info["is_html"]
            and "none" not in head_ar
            and ("bytes" not in head_ar or head_info["content_length"] == 0)
        )
        if need_range_check:
            req_hdrs = dict(per_req_base)
            req_hdrs["Range"] = "bytes=0-0"
            if not has_referer:
                req_hdrs["Referer"] = origin_referer(url)
            try:
                probe_url = str(resp.url) or url
                with cli.stream("GET", probe_url, headers=req_hdrs) as stream_resp:
                    if 200 <= stream_resp.status_code < 300:
                        range_info = extract_probe_info(stream_resp)
                        if stream_resp.status_code == 206:
                            try:
                                stream_resp.read()
                            except Exception:
                                pass
                        if not range_info["is_html"]:
                            merged = dict(head_info)
                            if range_info["status_code"] == 206:
                                merged["supports_range"] = True
                                merged["status_code"] = 206
                            elif range_info["status_code"] == 200:
                                # Server ignored Range: bytes=0-0 even if Accept-Ranges: bytes was sent
                                merged["supports_range"] = False
                            if range_info["content_length"] > 0:
                                merged["content_length"] = range_info["content_length"]
                            if range_info["resolved_url"]:
                                merged["resolved_url"] = range_info["resolved_url"]
                            if range_info["etag"] and not merged["etag"]:
                                merged["etag"] = range_info["etag"]
                            if range_info["last_modified"] and not merged["last_modified"]:
                                merged["last_modified"] = range_info["last_modified"]
                            if range_info.get("has_content_disposition"):
                                merged["has_content_disposition"] = True
                                if range_info["filename"]:
                                    merged["filename"] = range_info["filename"]
                            if range_info["is_attachment"]:
                                merged["is_attachment"] = True
                                if range_info["filename"]:
                                    merged["filename"] = range_info["filename"]
                            return _attach_redirect_cookies(cli, merged)
            except LoopbackRedirectBlocked:
                raise
            except httpx.HTTPError:
                pass
        return _attach_redirect_cookies(cli, head_info)

    norm_proxy = normalize_proxy_url(proxy_url)
    clean_local = str(local_address or "").strip()
    eff_owned_cookies = merged_cookies
    if eff_owned_cookies is None and client is not None:
        cli_cookies = getattr(client, "cookies", None)
        if cli_cookies:
            eff_owned_cookies = cli_cookies

    can_cffi = bool(has_curl_cffi())
    eff_cffi_imp = _infer_cffi_impersonate(req_base_headers.get("User-Agent") or user_agent)
    cffi_already_tried = False
    if (
        prefer_cffi
        and can_cffi
        and client is None
        and not is_loopback_url(url)
        and not hasattr(make_http_client, "_mock_name")
    ):
        cffi_already_tried = True
        try:
            with make_cffi_http_client(
                proxy_url=norm_proxy,
                local_address=clean_local or None,
                target_url=url,
                follow_redirects=True,
                timeout=httpx.Timeout(12.0, connect=8.0),
                headers=req_base_headers,
                cookies=eff_owned_cookies,
                impersonate=eff_cffi_imp,
            ) as cffi_first_client:
                cffi_first_info = _run_probe(cffi_first_client, {})
            if int(cffi_first_info.get("status_code") or 500) < 400 and not cffi_first_info.get("is_html"):
                cffi_first_info["used_cffi_tls"] = True
                return cffi_first_info
        except LoopbackRedirectBlocked:
            raise
        except Exception:
            pass

    initial_err: Exception | None = None
    info: dict[str, Any] | None = None
    if (
        _can_reuse_probe_client(client, url, norm_proxy, clean_local)
        and merged_cookies is cookies
        and (
            cookies is None
            or getattr(client, "cookies", None) is cookies
            or getattr(getattr(client, "cookies", None), "jar", None) is cookies
        )
    ):
        assert client is not None
        try:
            info = _run_probe(client, req_base_headers)
        except LoopbackRedirectBlocked:
            raise
        except httpx.HTTPError as exc:
            if not (allow_cffi_fallback and can_cffi):
                raise
            initial_err = exc
    else:
        try:
            with make_http_client(
                proxy_url=norm_proxy,
                local_address=clean_local or None,
                target_url=url,
                follow_redirects=True,
                timeout=httpx.Timeout(12.0, connect=8.0),
                headers=req_base_headers,
                cookies=eff_owned_cookies,
            ) as owned_client:
                info = _run_probe(owned_client, {})
        except LoopbackRedirectBlocked:
            raise
        except httpx.HTTPError as exc:
            if not (allow_cffi_fallback and can_cffi):
                raise
            initial_err = exc

    if allow_cffi_fallback and can_cffi and not cffi_already_tried:
        sc = int(info.get("status_code") or 500) if info is not None else 500
        needs_cffi = (
            info is None
            or sc in (403, 503)
            or (bool(info.get("is_html")) and not bool(info.get("is_attachment")))
            or (sc < 400 and not bool(info.get("supports_range")) and not bool(info.get("is_html")))
        )
        if needs_cffi:
            try:
                with make_cffi_http_client(
                    proxy_url=norm_proxy,
                    local_address=clean_local or None,
                    target_url=url,
                    follow_redirects=True,
                    timeout=httpx.Timeout(12.0, connect=8.0),
                    headers=req_base_headers,
                    cookies=eff_owned_cookies,
                    impersonate=eff_cffi_imp,
                ) as cffi_client:
                    cffi_info = _run_probe(cffi_client, {})
                cffi_sc = int(cffi_info.get("status_code") or 500)
                cffi_better = (
                    info is None
                    or (cffi_sc < 400 and not cffi_info.get("is_html") and (sc >= 400 or info.get("is_html")))
                    or (
                        cffi_sc < 400
                        and not cffi_info.get("is_html")
                        and bool(cffi_info.get("supports_range"))
                        and not bool(info.get("supports_range"))
                    )
                )
                if cffi_better:
                    cffi_info["used_cffi_tls"] = True
                    return cffi_info
            except LoopbackRedirectBlocked:
                raise
            except Exception:
                pass
    if info is None:
        assert initial_err is not None
        raise initial_err
    return info


def detect_captcha_or_challenge(html_text: str, status_code: int = 200) -> str | None:
    """Detect interactive anti-bot or CAPTCHA gates so we can report them honestly."""
    lower = html_text.lower()
    if status_code in (403, 429, 503):
        if "cf-turnstile" in lower or "challenge-platform" in lower or "just a moment..." in lower or "<title>just a moment" in lower:
            return "Blocked by Cloudflare anti-bot challenge — open the link in your browser to download."
    if any(
        marker in lower
        for marker in (
            "are you a human",
            "human verification",
            "verify you are human",
            "bot verification",
            "please verify that you are human",
        )
    ):
        return "Blocked by anti-bot verification ('Are you a human?') — open in your browser or refresh browser cookies after solving."
    if "cf-turnstile" in lower or "g-recaptcha" in lower or "h-captcha" in lower:
        if "downloadbutton" not in lower:
            return "Requires CAPTCHA verification in a web browser."
    return None


_PROXY_CRED_RE = re.compile(
    r"((?:https?|socks5h?|socks4a?)://)([^\s'\"<>/?#@]+:[^\s'\"<>/?]*)@",
    re.IGNORECASE,
)


def extract_proxy_secret_variants(proxy_url: str | None) -> list[str]:
    """Return raw, unquoted, and percent-encoded variants of any password embedded in `proxy_url`."""
    if not proxy_url:
        return []
    raw = proxy_url.strip()
    cands: list[str] = []
    try:
        pw = urlparse(raw).password
        if pw:
            cands.append(pw)
    except Exception:
        pass
    m_auth = re.match(r"^(?:[a-zA-Z0-9+.-]+://)?([^/?#\s]+)@[^/?#@\s]+", raw)
    if m_auth and ":" in m_auth.group(1):
        _, _, raw_pw = m_auth.group(1).partition(":")
        if raw_pw:
            cands.append(raw_pw)
    out: list[str] = []
    for c in cands:
        for variant in (c, unquote(c), quote(unquote(c), safe="")):
            if variant and variant not in out:
                out.append(variant)
    out.sort(key=len, reverse=True)
    return out


_REDACT_SENTINEL = "\x00\x01\x02\x01\x00"


def redact_secret_tokens(text: str, tokens: Any) -> str:
    """Replace candidate secret tokens in a single regex pass without ever self-corrupting `[REDACTED]`."""
    if not text:
        return text
    unique = sorted(
        {
            str(t)
            for t in (tokens or ())
            if t and not any(ch in str(t) for ch in ("\x00", "\x01", "\x02"))
        },
        key=len,
        reverse=True,
    )
    if not unique:
        return str(text)
    guarded = str(text).replace("[REDACTED]", _REDACT_SENTINEL)
    pattern = re.compile("|".join(re.escape(tok) for tok in unique))
    guarded = pattern.sub(_REDACT_SENTINEL, guarded)
    return guarded.replace(_REDACT_SENTINEL, "[REDACTED]")


def redact_proxy_error(text: str, proxy_url: str | None = None) -> str:
    """Scrub embedded proxy `user:pass@` URLs and secret variants from diagnostic error text."""
    if not text:
        return text
    redacted = _PROXY_CRED_RE.sub(r"\1[REDACTED]@", str(text))
    return redact_secret_tokens(redacted, extract_proxy_secret_variants(proxy_url))


def safe_json(resp: Any) -> Any:
    """Decode `resp.json()` safely, returning `{}` on invalid/non-JSON payloads."""
    try:
        return resp.json()
    except Exception:
        return {}


def callable_accepts_kwarg(fn: Callable[..., Any], kw_name: str) -> bool:
    """Return True if `fn` accepts keyword argument `kw_name` (or `**kwargs`), avoiding blind `TypeError` catches."""
    target: Any = fn
    if getattr(type(target), "__module__", "").startswith("unittest.mock"):
        se = getattr(target, "side_effect", None)
        wraps = getattr(target, "_mock_wraps", None)
        if callable(se) and not (isinstance(se, type) and issubclass(se, BaseException)):
            target = se
        elif callable(wraps):
            target = wraps
    try:
        sig = inspect.signature(target)
    except (TypeError, ValueError):
        return True
    if kw_name in sig.parameters:
        param = sig.parameters[kw_name]
        return param.kind in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        )
    return any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())


def filter_supported_kwargs(
    fn: Callable[..., Any],
    kwargs: dict[str, Any],
    *,
    required: tuple[str, ...] = ("proxy_url",),
) -> dict[str, Any]:
    """Return the subset of `kwargs` that `fn` accepts, resolved upfront (never via a blind `TypeError` retry).

    Keys in `required` (default: `proxy_url`) are never silently dropped: if `fn` cannot accept a non-None value for
    one of them, a RuntimeError is raised so a proxied transfer can never fall back to the real IP.
    """
    out: dict[str, Any] = {}
    for key, val in kwargs.items():
        if callable_accepts_kwarg(fn, key):
            out[key] = val
        elif key in required and val is not None:
            fn_name = getattr(fn, "__name__", None) or type(fn).__name__
            raise RuntimeError(f"{fn_name}() does not accept {key}; refusing to run without the selected route")
    return out
