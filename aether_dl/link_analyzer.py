# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Universal link extraction, media catalog/codec analysis, FTP/Data probing, yt-dlp, and deep scraping."""

from __future__ import annotations

import base64
import contextvars
import ftplib
import html as html_lib
import itertools
import mimetypes
import os
import re
try:
    import ssl
except ImportError:  # pragma: no cover (e.g. win32 platform spoof on Linux CPython)
    ssl = None  # type: ignore[assignment]
import subprocess
import sys
import threading
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import parse_qs, unquote, urlencode, urljoin, urlparse, urlunparse

import httpx
from bs4 import BeautifulSoup

from . import net_utils as _net_utils
from .cookies import load_cookie_jar, ydl_cookie_opts
from .debrid import is_debrid_only_host, is_debrid_supported_host, unrestrict_link
from .host_resolvers import HostCooldownDetected, is_file_host, resolve_file_host
from .mega_engine import MegaQuotaExceeded, resolve_mega_url
from .models import GrabbedItem
from .quotas import host_key_from_url
from .resolvers.common import LoopbackRedirectBlocked, _is_remote_to_loopback, _loopback_guard_hooks
from . import torrent_engine as _torrent_engine
from .torrent_engine import analyze_torrent_source, detect_torrent_engines
from .fs_io import _safe_which
from .net_utils import (
    USER_AGENT,
    callable_accepts_kwarg,
    detect_captcha_or_challenge,
    filename_from_url,
    infer_category,
    is_direct_extension,
    is_internal_url as _is_internal_url,
    is_loopback_url as _is_loopback_url,
    normalize_proxy_url as _normalize_proxy_url,
    origin_referer,
    probe_http,
    redact_proxy_error as _redact_proxy_error,
    sanitize_filename,
)
from .platform_utils import detect_js_runtimes, find_7z, find_binary, find_unrar

try:
    import yt_dlp
except ImportError:  # pragma: no cover
    yt_dlp = None  # type: ignore[assignment]


def _call_analyze_torrent_source(
    url_or_path: str,
    *,
    raw_bytes: bytes | None = None,
    proxy_url: str | None = None,
    allow_network_cache: bool = True,
) -> list[GrabbedItem]:
    kw: dict[str, Any] = {}
    if raw_bytes is not None:
        kw["raw_bytes"] = raw_bytes
    if not allow_network_cache and callable_accepts_kwarg(analyze_torrent_source, "allow_network_cache"):
        kw["allow_network_cache"] = False
    if proxy_url and callable_accepts_kwarg(analyze_torrent_source, "proxy_url"):
        return analyze_torrent_source(url_or_path, proxy_url=proxy_url, **kw)
    return analyze_torrent_source(url_or_path, **kw)


_ANALYZER_LOCAL_ADDRESS: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "aether_analyzer_local_address", default=None
)


def _make_analyzer_client(
    *,
    proxy_url: str | None = None,
    local_address: str | None = None,
    target_url: str = "",
    **kwargs: Any,
) -> httpx.Client:
    eff_local = local_address if local_address is not None else _ANALYZER_LOCAL_ADDRESS.get()
    fn = getattr(_net_utils, "make_http_client", None)
    if callable(fn) and getattr(_net_utils, "httpx", None) is httpx:
        if eff_local:
            return fn(proxy_url=proxy_url, local_address=eff_local, target_url=target_url, **kwargs)
        return fn(proxy_url=proxy_url, target_url=target_url, **kwargs)
    if target_url and _is_loopback_url(target_url):
        kwargs["proxy"] = None
        kwargs["trust_env"] = False
        return httpx.Client(**kwargs)
    norm_proxy = _normalize_proxy_url(proxy_url)
    clean_local = str(eff_local or "").strip()
    if norm_proxy:
        kwargs["proxy"] = norm_proxy
        kwargs["trust_env"] = False
    elif clean_local and kwargs.get("transport") is None:
        t_kw: dict[str, Any] = {"local_address": clean_local, "trust_env": False}
        for tk in ("verify", "cert", "http1", "http2", "limits"):
            if tk in kwargs and kwargs[tk] is not None:
                t_kw[tk] = kwargs[tk]
        kwargs["transport"] = httpx.HTTPTransport(**t_kw)
        kwargs["proxy"] = None
        kwargs["trust_env"] = False
    return httpx.Client(**kwargs)


def _call_probe_http(
    url: str,
    *,
    proxy_url: str | None = None,
    local_address: str | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    norm_proxy = _normalize_proxy_url(proxy_url)
    eff_local = str((local_address if local_address is not None else _ANALYZER_LOCAL_ADDRESS.get()) or "").strip() or None
    if norm_proxy or eff_local:
        extra_kw: dict[str, Any] = {}
        if norm_proxy and callable_accepts_kwarg(probe_http, "proxy_url"):
            extra_kw["proxy_url"] = norm_proxy
        if eff_local and callable_accepts_kwarg(probe_http, "local_address"):
            extra_kw["local_address"] = eff_local
        if (norm_proxy and "proxy_url" not in extra_kw) or (eff_local and "local_address" not in extra_kw):
            if kwargs.get("client") is None:
                with _make_analyzer_client(
                    proxy_url=norm_proxy,
                    local_address=eff_local,
                    target_url=url,
                    follow_redirects=True,
                    timeout=httpx.Timeout(12.0, connect=8.0),
                ) as tmp_cli:
                    return probe_http(url, **{**kwargs, "client": tmp_cli})
        return probe_http(url, **extra_kw, **kwargs)  # type: ignore[call-arg]
    return probe_http(url, **kwargs)

# Note: keep ']' allowed inside URLs temporarily so [01-10] bracket patterns can be expanded!
URL_REGEX = re.compile(
    r"""magnet:\?[^\s"'<>]+|(?:https?|hxxps?|ftps?|ftp)://[^\s"'<>]+|data:[a-zA-Z0-9.+/-]+(?:;base64)?,[A-Za-z0-9+/=%_-]+""",
    re.IGNORECASE,
)
B64_CANDIDATE_REGEX = re.compile(
    r"(?<![A-Za-z0-9+/])(aHR0cHM6Ly[A-Za-z0-9+/=]{8,16384}|aHR0cDov[A-Za-z0-9+/=]{8,16384}|ZnRwczovL[w-z0-9+/][A-Za-z0-9+/=]{7,16384}|ZnRwOi8v[A-Za-z0-9+/=]{8,16384}|bWFnbmV0Oj[A-Za-z0-9+/=]{8,16384})(?![A-Za-z0-9+/=])"
)
MAX_TORRENT_ANALYSIS_BYTES = 32 * 1024 * 1024  # 32 MiB
RANGE_PATTERN_REGEX = re.compile(r"\[(\d{1,5})-(\d{1,5})\]")
_YTDLP_EXTRACT_SEMAPHORE = threading.Semaphore(3)
_NON_MEDIA_BINARY_EXTS: frozenset[str] = frozenset({
    ".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".xz", ".txz", ".bz2", ".zst",
    ".iso", ".img", ".dmg", ".exe", ".msi", ".deb", ".rpm", ".apk", ".appimage",
    ".pkg", ".bin", ".pdf", ".epub", ".docx", ".xlsx", ".pptx", ".torrent",
})
_DEEP_SCAN_SKIP_EXTS: frozenset[str] = frozenset({".json", ".xml", ".svg", ".webp", ".ico", ".css", ".js"})

KNOWN_MEDIA_HOSTS = (
    "youtube.com",
    "youtu.be",
    "youtube-nocookie.com",
    "twitch.tv",
    "vimeo.com",
    "tiktok.com",
    "soundcloud.com",
    "instagram.com",
    "twitter.com",
    "x.com",
    "dailymotion.com",
    "dai.ly",
    "kick.com",
    "rumble.com",
    "bilibili.com",
    "reddit.com",
    "v.redd.it",
    "facebook.com",
    "fb.watch",
    "streamable.com",
    "bandcamp.com",
)

PLAIN_SHORTENER_DOMAINS = (
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "v.gd",
    "rb.gy",
    "cutt.ly",
    "rebrand.ly",
    "shorturl.at",
    "ow.ly",
    "buff.ly",
    "tiny.cc",
)

AD_SHORTENER_DOMAINS = (
    "adf.ly",
    "ouo.io",
    "ouo.press",
    "linkvertise.com",
    "exe.io",
    "cuty.io",
    "shrinkme.io",
    "shorte.st",
    "festyy.com",
    "gestyy.com",
    "work.ink",
    "loot-link.com",
    "lootdest.org",
    "fc.lc",
    "gplinks.co",
    "clk.sh",
    "droplink.co",
    "ziplinker.net",
    "v2links.com",
)


def is_ad_shortener_host(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return any(host == dom or host.endswith(f".{dom}") for dom in AD_SHORTENER_DOMAINS)


def _is_plain_shortener_host(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return any(host == dom or host.endswith(f".{dom}") for dom in PLAIN_SHORTENER_DOMAINS)


def _is_http_url(raw_url: str) -> bool:
    try:
        p = urlparse(str(raw_url or "").strip())
        return p.scheme.lower() in ("http", "https") and bool(p.netloc)
    except ValueError:
        return False


def _decode_adfly_ysmm(ysmm: str) -> str | None:
    if not ysmm or len(ysmm) < 6:
        return None
    left = ysmm[0::2]
    right = ysmm[1::2][::-1]
    joined = list(left + right)
    i = 0
    while i < len(joined):
        if joined[i].isdigit():
            j = i + 1
            while j < len(joined):
                if joined[j].isdigit():
                    s = int(joined[i]) ^ int(joined[j])
                    if s < 10:
                        joined[i] = str(s)
                    i = j
                    break
                j += 1
        i += 1
    try:
        raw = base64.b64decode("".join(joined)).decode("utf-8", errors="ignore")
        if len(raw) > 20:
            candidate = raw[16:-16].strip()
            if _is_http_url(candidate):
                return candidate
    except Exception:
        pass
    return None


def _safe_url_hostname(raw_url: str, default: str = "") -> str:
    """Return a clean hostname (no embedded `user:pass@` credentials and IPv6-safe)."""
    try:
        host = (urlparse(str(raw_url or "")).hostname or "").strip().strip("[]")
        return host or default
    except ValueError:
        return default


def _extract_static_query_redirect(url: str) -> str | None:
    parsed = urlparse(url)
    qs = parse_qs(parsed.query)
    host = (parsed.hostname or "").lower()
    keys: tuple[str, ...] = (
        ("q", "url", "u", "r", "target", "dest", "redirect", "to")
        if (host in ("www.google.com", "google.com") and parsed.path.rstrip("/") == "/url")
        else ("url", "u", "r", "target", "dest", "redirect", "to")
    )
    for key in keys:
        vals = qs.get(key) or []
        for raw_v in vals:
            val = unquote(raw_v).strip()
            if val.startswith(("http://", "https://")):
                return val
            if val.startswith(("aHR0cHM6", "aHR0cDov")):
                padded = val + "=" * ((4 - len(val) % 4) % 4)
                try:
                    decoded = base64.b64decode(padded).decode("utf-8", errors="ignore").strip()
                    if decoded.startswith(("http://", "https://")):
                        return decoded
                except Exception:
                    pass
    return None


_KNOWN_QUERY_REDIRECT_HOSTS: frozenset[str] = frozenset({
    "l.facebook.com",
    "lm.facebook.com",
    "out.reddit.com",
    "l.instagram.com",
    "t.umblr.com",
    "vk.com",
    "exit.sc",
    "steamcommunity.com",
    "away.vk.com",
})
_QUERY_REDIRECT_PATH_RE = re.compile(r"^/(?:url|redirect|out|go|away|l\.php|linkfilter|redir)(?:/|$)", re.IGNORECASE)


def _should_check_query_redirect(url: str) -> bool:
    if is_ad_shortener_host(url):
        return False
    if _is_plain_shortener_host(url):
        return True
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if host in _KNOWN_QUERY_REDIRECT_HOSTS:
        return True
    if host in ("www.google.com", "google.com") and parsed.path.rstrip("/") == "/url":
        return True
    if is_file_host(url) or is_media_host(url) or is_direct_extension(url):
        return False
    if _QUERY_REDIRECT_PATH_RE.match(parsed.path or ""):
        return True
    return False


def unwrap_static_redirects(url: str, max_hops: int = 8, *, raise_on_blocked: bool = False) -> str:
    """Offline-unwrap static query redirectors (l.facebook.com/l.php?u=..., google.com/url?q=...) without network I/O,
    so proxy route policy can be evaluated against the real destination; never hops remote -> loopback/internal."""
    current = str(url or "")
    for _ in range(max_hops):
        if not current.lower().startswith(("http://", "https://")) or not _should_check_query_redirect(current):
            break
        q_next = _extract_static_query_redirect(current)
        if not q_next or q_next == current:
            break
        if _is_remote_to_loopback(current, q_next):
            if raise_on_blocked:
                raise LoopbackRedirectBlocked(
                    "Blocked redirect from a remote URL to a loopback or internal network address"
                )
            break
        current = q_next
    return current


def unwrap_redirect_chain(
    url: str,
    cookies: Any = None,
    max_hops: int = 8,
    *,
    proxy_url: str | None = None,
    proxy_required_check: Any = None,
    raise_on_blocked: bool = False,
) -> tuple[str, bool]:
    """Resolve chained shorteners/redirectors statically; return (final_url, needs_interactive_capture).

    Remote -> loopback/internal hops are never followed (SSRF guard). Without `proxy_url`, a hop whose
    host `proxy_required_check(url)` reports as proxy-only is never fetched directly.
    """
    current = url
    visited: set[str] = set()
    client_cm: Any = None
    client: Any = None
    try:
        for _ in range(max_hops):
            if current in visited:
                break
            visited.add(current)

            if _should_check_query_redirect(current):
                q_next = _extract_static_query_redirect(current)
                if q_next and q_next != current:
                    if _is_remote_to_loopback(current, q_next):
                        if raise_on_blocked:
                            raise LoopbackRedirectBlocked(
                                "Blocked redirect from a remote URL to a loopback or internal network address"
                            )
                        break
                    current = q_next
                    continue

            is_ad = is_ad_shortener_host(current)
            is_plain = _is_plain_shortener_host(current)
            if not (is_ad or is_plain):
                break
            if not proxy_url and callable(proxy_required_check):
                try:
                    hop_needs_proxy = bool(proxy_required_check(current))
                except Exception:
                    hop_needs_proxy = True
                if hop_needs_proxy:
                    break

            try:
                if client is None:
                    client_cm = _make_analyzer_client(
                        proxy_url=proxy_url,
                        target_url=current,
                        follow_redirects=False,
                        timeout=httpx.Timeout(10.0, connect=5.0),
                        headers={"User-Agent": USER_AGENT},
                        cookies=cookies,
                    )
                    client = client_cm.__enter__()
                if isinstance(httpx.Client, type):
                    with client.stream("GET", current) as r:
                        status_code = r.status_code
                        loc = r.headers.get("location")
                        ctype = (r.headers.get("content-type") or "").lower()
                        if 300 <= status_code < 400 and loc:
                            nxt = urljoin(current, loc.strip())
                            if not _is_http_url(nxt):
                                break
                            if _is_remote_to_loopback(current, nxt):
                                if raise_on_blocked:
                                    raise LoopbackRedirectBlocked(
                                        "Blocked redirect from a remote URL to a loopback or internal network address"
                                    )
                                break
                            if nxt != current:
                                current = nxt
                                continue
                        body = ""
                        if "html" in ctype:
                            chunks: list[bytes] = []
                            tot = 0
                            for part in r.iter_bytes(chunk_size=32768):
                                chunks.append(part)
                                tot += len(part)
                                if tot >= 2 * 1024 * 1024:
                                    break
                            body = b"".join(chunks).decode(r.encoding or "utf-8", errors="replace")
                else:
                    r = client.get(current)
                    loc = r.headers.get("location")
                    if 300 <= r.status_code < 400 and loc:
                        nxt = urljoin(current, loc.strip())
                        if not _is_http_url(nxt):
                            break
                        if _is_remote_to_loopback(current, nxt):
                            if raise_on_blocked:
                                raise LoopbackRedirectBlocked(
                                    "Blocked redirect from a remote URL to a loopback or internal network address"
                                )
                            break
                        if nxt != current:
                            current = nxt
                            continue
                    body = r.text if "html" in (r.headers.get("content-type") or "").lower() else ""
                if body:
                    if is_ad:
                        m_ysmm = re.search(r"""var\s+ysmm\s*=\s*['"]([^'"]+)['"]""", body)
                        if m_ysmm:
                            dec = _decode_adfly_ysmm(m_ysmm.group(1))
                            if dec and _is_http_url(dec) and dec != current:
                                if _is_remote_to_loopback(current, dec):
                                    if raise_on_blocked:
                                        raise LoopbackRedirectBlocked(
                                            "Blocked redirect from a remote URL to a loopback or internal network address"
                                        )
                                    break
                                current = dec
                                continue
                    m_meta = re.search(
                        r"""<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]+content\s*=\s*["'][^"']*url\s*=\s*([^"'\s>]+)""",
                        body,
                        re.IGNORECASE,
                    )
                    if m_meta and is_plain:
                        nxt = urljoin(current, html_lib.unescape(m_meta.group(1).strip()))
                        if _is_http_url(nxt) and nxt != current:
                            if _is_remote_to_loopback(current, nxt):
                                if raise_on_blocked:
                                    raise LoopbackRedirectBlocked(
                                        "Blocked redirect from a remote URL to a loopback or internal network address"
                                    )
                                break
                            current = nxt
                            continue
            except LoopbackRedirectBlocked:
                raise
            except Exception:
                pass

            if is_ad:
                return current, True
            break
    finally:
        if client_cm is not None:
            try:
                client_cm.__exit__(None, None, None)
            except Exception:
                pass

    return current, is_ad_shortener_host(current)

# Default fallback quality list (used when detailed streams aren't populated yet, e.g., flat playlists)
MEDIA_QUALITY_FORMATS: list[dict[str, Any]] = [
    {"id": "best", "label": "Best Quality (Auto)", "ext": "mp4", "available": True},
    {"id": "2160p", "label": "4K Ultra HD (2160p)", "ext": "mp4", "available": True},
    {"id": "1440p", "label": "2K QHD (1440p)", "ext": "mp4", "available": True},
    {"id": "1080p", "label": "Full HD (1080p)", "ext": "mp4", "available": True},
    {"id": "720p", "label": "HD (720p)", "ext": "mp4", "available": True},
    {"id": "480p", "label": "SD (480p)", "ext": "mp4", "available": True},
    {"id": "360p", "label": "360p", "ext": "mp4", "available": True},
    {"id": "audio_mp3", "label": "Audio Only (MP3 320k)", "ext": "mp3", "available": True},
    {"id": "audio_flac", "label": "Audio Only (FLAC)", "ext": "flac", "available": True},
]

# Full ordered video resolution tiers with height matching bands (min_h, max_h)
RESOLUTION_TIERS: list[tuple[str, str, tuple[int, int] | None, bool]] = [
    # (id, label, height_band, always_show)
    ("best", "Best Quality (Auto)", None, True),
    ("2160p", "4K Ultra HD (2160p)", (2000, 9999), True),
    ("1440p", "2K QHD (1440p)", (1300, 1999), False),
    ("1080p", "Full HD (1080p)", (960, 1299), True),
    ("720p", "HD (720p)", (640, 959), True),
    ("480p", "SD (480p)", (420, 639), False),
    ("360p", "360p", (300, 419), False),
    ("240p", "240p", (200, 299), False),
    ("144p", "144p", (1, 199), False),
]

_TIER_BANDS: dict[str, tuple[int, int]] = {
    tid: band for tid, _lbl, band, _always in RESOLUTION_TIERS if band is not None
}

_CODEC_LABELS: dict[str, str] = {
    "av01": "AV1",
    "vp9": "VP9",
    "avc1": "H.264",
    "hevc": "HEVC",
    "mp4a": "AAC",
    "opus": "Opus",
}
_CODEC_ORDER = {"av01": 0, "vp9": 1, "hevc": 2, "avc1": 3}

_TYPICAL_VIDEO_KBPS: dict[str, int] = {
    "best": 5000,
    "2160p": 16000,
    "1440p": 9000,
    "1080p": 5000,
    "720p": 2500,
    "480p": 1200,
    "360p": 700,
    "240p": 400,
    "144p": 200,
}


def is_media_host(url: str) -> bool:
    """Return True if URL belongs to a known video/audio streaming platform."""
    host = (urlparse(url).hostname or "").lower()
    return any(host == dom or host.endswith(f".{dom}") for dom in KNOWN_MEDIA_HOSTS)


FAST_FREE_HOSTS: frozenset[str] = frozenset({
    "gofile.io",
    "buzzheavier.com",
    "fuckingfast.co",
    "mediafire.com",
    "krakenfiles.com",
    "workupload.com",
    "vikingfile.com",
    "vik1ngf1le.site",
    "pixeldrain.com",
    "swisstransfer.com",
    "qiwi.gg",
    "catbox.moe",
    "files.catbox.moe",
    "litterbox.catbox.moe",
    "filebin.net",
    "dropbox.com",
    "drive.google.com",
    "drive.usercontent.google.com",
    "pcloud.link",
    "disk.yandex.com",
    "disk.yandex.ru",
    "1fichier.com",
    "mega.nz",
    "mega.co.nz",
    "github.com",
    "raw.githubusercontent.com",
    "gitlab.com",
    "codeberg.org",
    "huggingface.co",
    "archive.org",
    "sourceforge.net",
    "modrinth.com",
    "bunkr",
    "cyberdrop",
})


def classify_host_speed(url: str, *, is_debrid: bool = False, engine: str = "http") -> tuple[int, str]:
    """Return (sort_rank, tier_label) prioritizing Debrid and uncapped fast mirrors over throttled hosts."""
    if is_debrid:
        return (0, "debrid")
    if engine in ("torrent", "ytdlp"):
        return (1, "fast")
    host = (urlparse(url or "").hostname or "").lower()
    if host and any(host == tok or host.endswith(f".{tok}") or (tok in ("bunkr", "cyberdrop") and tok in host) for tok in FAST_FREE_HOSTS):
        return (1, "fast")
    if is_debrid_only_host(url):
        return (3, "throttled")
    return (2, "standard")


def expand_url_pattern(url: str, max_items: int = 200) -> list[str]:
    """Expand one or more JDownloader-style numeric bracket patterns like s[01-02]e[01-05].mkv."""
    matches = list(RANGE_PATTERN_REGEX.finditer(url))
    if not matches:
        return [url]
    # Validate total Cartesian product stays within max_items
    total = 1
    ranges: list[tuple[re.Match[str], int, int, int]] = []
    for match in matches:
        start_s, end_s = match.group(1), match.group(2)
        start_n, end_n = int(start_s), int(end_s)
        if end_n < start_n:
            return [url]
        count = end_n - start_n + 1
        total *= count
        if total > max_items:
            return [url]
        width = len(start_s) if start_s.startswith("0") else 0
        ranges.append((match, start_n, end_n, width))

    # Build literal segments & token lists left-to-right so Cartesian product reads naturally
    literals: list[str] = []
    token_lists: list[list[str]] = []
    pos = 0
    for match, start_n, end_n, width in ranges:
        literals.append(url[pos : match.start()])
        token_lists.append([str(num).zfill(width) if width > 0 else str(num) for num in range(start_n, end_n + 1)])
        pos = match.end()
    literals.append(url[pos:])

    results: list[str] = []
    for combo in itertools.product(*token_lists):
        parts: list[str] = []
        for idx, tok in enumerate(combo):
            parts.append(literals[idx])
            parts.append(tok)
        parts.append(literals[-1])
        results.append("".join(parts))
    return results


def _decode_base64_urls(raw_text: str) -> str:
    """Decode standalone Base64-encoded http/https/ftp/magnet URL blocks without duplicating query-embedded tokens."""
    url_spans = [(m.start(), m.end()) for m in URL_REGEX.finditer(raw_text)]
    extras: list[str] = []
    for m in B64_CANDIDATE_REGEX.finditer(raw_text):
        ms, me = m.start(1), m.end(1)
        if any(us <= ms and me <= ue for us, ue in url_spans):
            continue
        cand = m.group(1)
        padded = cand + "=" * ((4 - len(cand) % 4) % 4)
        try:
            decoded = base64.b64decode(padded).decode("utf-8", errors="ignore").strip()
            if decoded.lower().startswith(("http://", "https://", "ftp://", "ftps://", "magnet:?")):
                extras.append(decoded)
        except Exception:
            continue
    return f"{raw_text}\n" + "\n".join(extras) if extras else raw_text


def extract_urls(raw_text: str) -> list[str]:
    """Extract, de-obfuscate (hxxps/base64), expand [01-10] ranges, and deduplicate URLs."""
    if not raw_text:
        return []
    enriched = _decode_base64_urls(raw_text)
    seen: set[str] = set()
    urls: list[str] = []

    for match in URL_REGEX.findall(enriched):
        cleaned = match.rstrip(".,;:!?\"'")
        while cleaned.endswith(")") and cleaned.count("(") < cleaned.count(")"):
            cleaned = cleaned[:-1].rstrip(".,;:!?\"'")
        while cleaned.endswith("]") and cleaned.count("[") < cleaned.count("]"):
            cleaned = cleaned[:-1].rstrip(".,;:!?\"'")

        lower = cleaned.lower()
        if lower.startswith("hxxp://"):
            cleaned = "http://" + cleaned[7:]
        elif lower.startswith("hxxps://"):
            cleaned = "https://" + cleaned[8:]
        lower = cleaned.lower()

        # Never expand [01-10] bracket patterns inside magnet: or data: URIs
        if lower.startswith(("data:", "magnet:")):
            if cleaned not in seen:
                seen.add(cleaned)
                urls.append(cleaned)
            continue

        for expanded in expand_url_pattern(cleaned):
            if expanded in seen:
                continue
            try:
                parsed = urlparse(expanded)
                _ = parsed.hostname
                _ = parsed.port
            except ValueError:
                continue
            if parsed.scheme.lower() in ("http", "https", "ftp", "ftps") and parsed.netloc:
                seen.add(expanded)
                urls.append(expanded)
    return urls


def normalize_share_url(url: str) -> str:
    """Transform common cloud/code share URLs into direct binary download URLs."""
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
    except ValueError:
        return url
    path = parsed.path

    if host in ("github.com", "www.github.com"):
        parts = [p for p in path.split("/") if p]
        if len(parts) >= 4 and parts[2] == "blob":
            owner, repo, _, ref = parts[:4]
            rest = "/".join(parts[4:])
            if rest:
                return f"https://raw.githubusercontent.com/{owner}/{repo}/{ref}/{rest}"

    if host in ("drive.google.com", "docs.google.com"):
        file_m = re.search(r"/file/d/([a-zA-Z0-9_-]+)", path)
        qs = parse_qs(parsed.query)
        file_id = file_m.group(1) if file_m else (qs.get("id", [None])[0])
        if file_id and re.fullmatch(r"[a-zA-Z0-9_-]+", file_id) and "/folders/" not in path:
            return f"https://drive.usercontent.google.com/download?id={file_id}&export=download&confirm=t"

    if (host == "dropbox.com" or host.endswith(".dropbox.com")) and ("/s/" in path or "/scl/fi/" in path):
        qs = parse_qs(parsed.query, keep_blank_values=True)
        qs["dl"] = ["1"]
        new_query = urlencode(qs, doseq=True)
        return urlunparse(parsed._replace(query=new_query))

    if host in ("pixeldrain.com", "www.pixeldrain.com"):
        pd_m = re.match(r"^/u/([a-zA-Z0-9_-]+)$", path)
        if pd_m:
            return f"https://pixeldrain.com/api/file/{pd_m.group(1)}?download"

    if host == "huggingface.co" and "/blob/" in path:
        return url.replace("/blob/", "/resolve/", 1)

    if host in ("onedrive.live.com",) and "download=1" not in parsed.query:
        sep = "&" if parsed.query else ""
        return urlunparse(parsed._replace(query=f"{parsed.query}{sep}download=1"))

    return url


def _analyze_ftp(url: str) -> list[GrabbedItem]:
    """Probe an FTP/FTPS URL cleanly using ftplib without crashing httpx."""
    parsed = urlparse(url)
    host = parsed.hostname or "ftp"
    fname = sanitize_filename(PurePosixPath(unquote(parsed.path)).name, "ftp_download.bin")
    try:
        port = parsed.port or 21
    except ValueError:
        return [
            GrabbedItem(
                url=url,
                resolved_url=url,
                filename=fname,
                package_name=host,
                size_bytes=0,
                engine="ftp",
                category="other",
                selected=False,
                status="error",
                error="Invalid FTP port in URL (must be a number between 1 and 65535).",
            )
        ]
    size_bytes = 0
    ftp: ftplib.FTP | None = None
    try:
        if parsed.scheme.lower() == "ftps":
            ftp_cls = ftplib.FTP_TLS
            if ssl is not None and callable_accepts_kwarg(ftp_cls, "context"):
                ftp = ftp_cls(context=ssl.create_default_context())
            else:
                ftp = ftp_cls()
        else:
            ftp = ftplib.FTP()
        ftp.connect(host, port, timeout=8)
        ftp_user = unquote(parsed.username) if parsed.username else "anonymous"
        ftp_pass = unquote(parsed.password) if parsed.password else "anonymous@"
        ftp.login(ftp_user, ftp_pass)
        if isinstance(ftp, ftplib.FTP_TLS):
            ftp.prot_p()
        ftp.voidcmd("TYPE I")
        sz = ftp.size(unquote(parsed.path))
        if sz is not None and sz > 0:
            size_bytes = int(sz)
        ftp.quit()
        ftp = None
    except Exception:
        pass
    finally:
        if ftp is not None:
            try:
                ftp.close()
            except Exception:
                pass
    return [
        GrabbedItem(
            url=url,
            resolved_url=url,
            filename=fname,
            package_name=host,
            size_bytes=size_bytes,
            engine="ftp",
            category=infer_category(fname),
            formats=[{"id": "best", "label": "FTP Binary", "ext": Path(fname).suffix.lstrip(".")}],
            selected_format="best",
            supports_range=True,
            status="ready",
        )
    ]


def _analyze_data_uri(url: str) -> list[GrabbedItem]:
    """Analyze a data: URI (e.g., embedded base64 image/document)."""
    header, _, payload = url.partition(",")
    mime = "application/octet-stream"
    if header.startswith("data:"):
        meta = header[5:]
        parts = meta.split(";")
        if parts and "/" in parts[0]:
            mime = parts[0].strip().lower()
    is_b64 = ";base64" in header.lower()
    try:
        raw = base64.b64decode(payload) if is_b64 else unquote(payload).encode("utf-8")
        size = len(raw)
    except Exception:
        size = 0
    ext = mimetypes.guess_extension(mime) or ".bin"
    fname = f"embedded_data{ext}"
    return [
        GrabbedItem(
            url=url,
            resolved_url=url,
            filename=fname,
            package_name="Embedded Data",
            size_bytes=size,
            engine="data",
            category=infer_category(fname, mime),
            formats=[{"id": "best", "label": "Embedded File", "ext": ext.lstrip(".")}],
            selected_format="best",
            supports_range=False,
            status="ready",
        )
    ]


class _SilentYdlLogger:
    """Captures yt-dlp errors cleanly without spamming stdout/stderr."""

    def __init__(self) -> None:
        self.last_error = ""

    def debug(self, msg: str) -> None:
        return

    def warning(self, msg: str) -> None:
        return

    def error(self, msg: str) -> None:
        cleaned = re.sub(r"^ERROR:\s*", "", str(msg).strip())
        if cleaned:
            self.last_error = cleaned


def _normalize_vcodec(raw: str | None) -> tuple[str, str]:
    v = (raw or "").strip().lower()
    if v.startswith("av01"):
        return "av01", "AV1"
    if v.startswith(("vp9", "vp09")):
        return "vp9", "VP9"
    if v.startswith(("avc1", "h264")):
        return "avc1", "H.264"
    if v.startswith(("hev1", "hvc1", "hevc", "h265")):
        return "hevc", "HEVC"
    short = v.split(".")[0] or "unknown"
    return short, _CODEC_LABELS.get(short, short.upper())


def _fmt_size_and_est(f: dict[str, Any], duration: int) -> tuple[int, bool]:
    exact = f.get("filesize")
    if exact:
        return int(exact), False
    approx = f.get("filesize_approx")
    if approx:
        return int(approx), True
    tbr = f.get("tbr") or 0
    if tbr and duration:
        return int(float(tbr) * 1000 / 8 * duration), True
    return 0, True


def _infer_format_height(f: dict[str, Any]) -> int:
    """Return video height from `height`, `resolution` (e.g. 1920x1080), or `format_note` (e.g. 1080p60)."""
    h = int(f.get("height") or 0)
    if h > 0:
        return h
    for hint_str in (str(f.get("resolution") or ""), str(f.get("format_note") or "")):
        m_res = re.search(r"(?:\d+x(\d{3,4})\b|(?<!\d)(\d{3,4})p(?:\d{2,3})?\b)", hint_str, re.IGNORECASE)
        if m_res:
            return int(m_res.group(1) or m_res.group(2))
    return 0


def extract_media_catalog(info: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Normalize yt-dlp raw formats into deduplicated video and audio stream catalogs."""
    formats = info.get("formats") or []
    duration = int(info.get("duration") or 0)
    is_live = bool(info.get("is_live"))

    has_direct_video = any(
        "m3u8" not in str(f.get("protocol") or "").lower()
        and f.get("vcodec") not in ("none", "images")
        and _infer_format_height(f) > 0
        for f in formats
    )

    # Group best candidate per (ext, height, fps, vcodec)
    best_video: dict[tuple[str, int, int, str], tuple[tuple[Any, ...], dict[str, Any]]] = {}
    audio_list: list[dict[str, Any]] = []

    for f in formats:
        ext = (f.get("ext") or "").lower()
        vcodec_raw = f.get("vcodec")
        acodec_raw = f.get("acodec")
        if ext == "mhtml" or vcodec_raw == "images":
            continue
        # Progressive combined formats on smaller extractors sometimes omit both vcodec and acodec (None)
        inferred_height = _infer_format_height(f)
        if vcodec_raw is None and acodec_raw is None and inferred_height > 0:
            vcodec_raw = "avc1"
            acodec_raw = "mp4a"
        if vcodec_raw in (None, "none") and acodec_raw in (None, "none"):
            continue

        fid = str(f.get("format_id") or "")
        if not fid:
            if vcodec_raw not in (None, "none") and inferred_height > 0:
                fid = f"v{inferred_height}"
            elif acodec_raw not in (None, "none"):
                fid = "audio"
            else:
                continue
        proto = str(f.get("protocol") or "").lower()
        note = str(f.get("format_note") or "")
        is_hls = "m3u8" in proto
        if not is_live and has_direct_video and is_hls and vcodec_raw not in (None, "none"):
            # Skip redundant HLS variants on non-live videos when direct HTTPS DASH streams exist
            continue
        score_untested = 0 if (not is_live and "untested" in note.lower() and is_hls) else 1

        if vcodec_raw not in (None, "none") and inferred_height > 0:
            height = inferred_height
            fps = int(round(float(f.get("fps") or 30)))
            vcodec_id, vcodec_label = _normalize_vcodec(str(vcodec_raw))
            tbr_kbps = int(round(float(f.get("vbr") or f.get("tbr") or 0)))
            size_bytes, is_est = _fmt_size_and_est(f, duration)
            has_audio = acodec_raw not in (None, "none")

            # Score prefers tested, direct HTTPS, separate video stream (or progressive), highest bitrate/exact size
            score = (
                score_untested,
                1 if "m3u8" not in proto else 0,
                1 if not has_audio else 0,
                1 if not is_est else 0,
                tbr_kbps,
            )
            entry = {
                "format_id": fid,
                "ext": ext or "mp4",
                "height": height,
                "fps": fps,
                "vcodec": vcodec_id,
                "vcodec_label": vcodec_label,
                "tbr_kbps": tbr_kbps,
                "filesize": 0 if is_live else size_bytes,
                "estimated": False if is_live else is_est,
                "has_audio": has_audio,
                "direct": 0 if is_hls else 1,
            }
            key = (entry["ext"], height, fps, vcodec_id)
            prev = best_video.get(key)
            if prev is None or score > prev[0]:
                best_video[key] = (score, entry)
        elif vcodec_raw in (None, "none") and acodec_raw not in (None, "none"):
            if acodec_raw == "unknown" and "m3u8" in proto:
                continue
            abr = int(round(float(f.get("abr") or f.get("tbr") or 0)))
            sz, is_est = _fmt_size_and_est(f, duration)
            audio_list.append(
                {
                    "format_id": fid,
                    "ext": ext or "m4a",
                    "acodec": str(acodec_raw),
                    "abr_kbps": abr,
                    "filesize": 0 if is_live else sz,
                    "estimated": False if is_live else is_est,
                    "score": (score_untested, 1 if "m3u8" not in proto else 0, abr),
                }
            )

    media_streams = [pair[1] for pair in best_video.values()]
    media_streams.sort(key=lambda s: (s["height"], s["fps"], s["tbr_kbps"]), reverse=True)
    audio_list.sort(key=lambda a: a["score"], reverse=True)
    for a in audio_list:
        a.pop("score", None)
    return media_streams, audio_list


def _match_tier_streams(streams: list[dict[str, Any]], tier_id: str) -> list[dict[str, Any]]:
    if not streams:
        return []
    if tier_id == "best":
        max_h = max(s["height"] for s in streams)
        return [s for s in streams if s["height"] >= max_h - 20]
    band = _TIER_BANDS.get(tier_id)
    if not band:
        return []
    lo, hi = band
    return [s for s in streams if lo <= s["height"] <= hi]


def _pick_audio_for_container(audio_streams: list[dict[str, Any]], container: str) -> dict[str, Any] | None:
    if not audio_streams:
        return None
    if container == "mp4":
        for a in audio_streams:
            if a["ext"] in ("m4a", "mp4"):
                return a
    elif container == "webm":
        for a in audio_streams:
            if a["ext"] == "webm":
                return a
    return audio_streams[0]


def resolve_grabbed_media_selection(item: GrabbedItem, changed_field: str = "") -> None:
    """Recompute available containers, resolutions, codecs, size, bitrate, and format spec for a GrabbedItem."""
    if item.engine != "ytdlp":
        return

    media_streams = item.media_streams or []
    audio_streams = item.audio_streams or []
    duration = int(item.duration or 0)
    is_live = bool(item.is_live)

    # Keep available flag synced across displayed tiers even when audio preset is picked later
    present_exts: list[str] = []
    for ext_name in ("mp4", "webm", "mkv"):
        if any(s["ext"] == ext_name for s in media_streams):
            present_exts.append(ext_name)
    for s in media_streams:
        if s["ext"] not in present_exts:
            present_exts.append(s["ext"])

    if len(present_exts) > 1:
        avail_containers = [{"id": "auto", "label": "Auto"}] + [
            {"id": e, "label": e.upper() if e != "webm" else "WebM"} for e in present_exts
        ]
    elif len(present_exts) == 1:
        e = present_exts[0]
        avail_containers = [{"id": e, "label": e.upper() if e != "webm" else "WebM"}]
    else:
        avail_containers = []

    valid_c_ids = {c["id"] for c in avail_containers}
    if avail_containers and item.selected_container not in valid_c_ids:
        item.selected_container = avail_containers[0]["id"]

    # Bidirectional sync: when user changes Codec (e.g. VP9) first, align Container if needed
    if (
        changed_field == "codec"
        and item.selected_codec not in ("", "auto")
        and media_streams
        and item.selected_format not in ("audio_mp3", "audio_flac")
    ):
        all_r = _match_tier_streams(media_streams, item.selected_format) or _match_tier_streams(media_streams, "best")
        matching_exts = [
            e for e in present_exts if any(s["ext"] == e and s["vcodec"] == item.selected_codec for s in all_r)
        ]
        if matching_exts:
            if item.selected_container == "auto" and len(matching_exts) == 1:
                item.selected_container = matching_exts[0]
            elif item.selected_container != "auto" and item.selected_container not in matching_exts:
                item.selected_container = matching_exts[0]

    pool_c = (
        media_streams
        if (not avail_containers or item.selected_container == "auto")
        else [s for s in media_streams if s["ext"] == item.selected_container]
    )

    # Determine which resolution tiers should appear in the Quality menu:
    # Always show 'best', 2160p, 1080p, 720p, plus any other tier present anywhere in media_streams
    present_tiers_any = {
        tid
        for tid, _lbl, band, _always in RESOLUTION_TIERS
        if band is not None and _match_tier_streams(media_streams, tid)
    }
    ext_display = (
        item.selected_container
        if item.selected_container in ("mp4", "webm", "mkv")
        else "mp4"
    )

    # Pure audio-only platforms (SoundCloud, Bandcamp, podcasts) — keep audio category & audio-only presets
    if not media_streams and audio_streams:
        best_a = audio_streams[0]
        native_ext = str(best_a.get("ext") or "m4a").lstrip(".").lower()
        if native_ext not in ("mp3", "flac", "m4a", "opus", "ogg", "wav", "aac"):
            native_ext = "m4a"
        item.category = "audio"
        item.available_containers = []
        item.available_codecs = []
        item.formats = [
            {"id": "best", "label": f"Original Audio ({native_ext.upper()})", "ext": native_ext, "available": True},
            {"id": "audio_mp3", "label": "Audio Only (MP3 320k)", "ext": "mp3", "available": True},
            {"id": "audio_flac", "label": "Audio Only (FLAC)", "ext": "flac", "available": True},
        ]
        if item.selected_format not in ("best", "audio_mp3", "audio_flac"):
            item.selected_format = "best"
        if item.selected_format == "best":
            item.filename = replace_media_ext(item.filename, f".{native_ext}")
            item.bitrate_kbps = int(best_a.get("abr_kbps") or 0)
            item.fps = 0
            item.size_bytes = 0 if is_live else int(best_a.get("filesize") or 0)
            item.size_estimated = not is_live and bool(best_a.get("estimated", True))
            fid = str(best_a.get("format_id") or "")
            item.resolved_format_spec = f"{fid}/bestaudio/best" if fid else "bestaudio/best"
            return

    if media_streams:
        formats_out: list[dict[str, Any]] = []
        for tid, label, band, always_show in RESOLUTION_TIERS:
            if not always_show and tid not in present_tiers_any:
                continue
            avail = bool(pool_c) if tid == "best" else bool(_match_tier_streams(pool_c, tid))
            formats_out.append({"id": tid, "label": label, "ext": ext_display, "available": avail})
        formats_out.append({"id": "audio_mp3", "label": "Audio Only (MP3 320k)", "ext": "mp3", "available": True})
        formats_out.append({"id": "audio_flac", "label": "Audio Only (FLAC)", "ext": "flac", "available": True})
        item.formats = formats_out

        # Ensure selected_format is valid and available in pool_c
        avail_map = {f["id"]: bool(f.get("available", True)) for f in item.formats}
        if not avail_map.get(item.selected_format, False):
            item.selected_format = "best"
    elif item.formats:
        # Flat playlist / metadata-less fallback: keep existing formats untouched
        pass

    # Audio-only handling
    if item.selected_format in ("audio_mp3", "audio_flac"):
        item.category = "audio"
        item.available_containers = []
        item.available_codecs = []
        ext_target = ".mp3" if item.selected_format == "audio_mp3" else ".flac"
        item.filename = replace_media_ext(item.filename, ext_target)
        best_a = audio_streams[0] if audio_streams else None
        if item.selected_format == "audio_mp3":
            item.bitrate_kbps = 320
            item.fps = 0
            item.size_bytes = 0 if is_live else (int(duration * 320_000 / 8) if duration else (best_a["filesize"] if best_a else 0))
            item.size_estimated = not is_live and item.size_bytes > 0
        else:
            item.bitrate_kbps = 850
            item.fps = 0
            if is_live:
                item.size_bytes = 0
                item.size_estimated = False
            elif best_a and best_a.get("filesize"):
                item.size_bytes = int(best_a["filesize"] * 5.5)
                item.size_estimated = True
            elif duration:
                item.size_bytes = int(duration * 850_000 / 8)
                item.size_estimated = True
            else:
                item.size_bytes = 0
                item.size_estimated = False
        item.resolved_format_spec = "bestaudio/best"
        return

    # Video handling
    item.category = "video"
    item.available_containers = avail_containers

    if not pool_c:
        # Flat entry without detailed format list: use size_by_format if available
        if item.size_by_format.get(item.selected_format):
            item.size_bytes = item.size_by_format[item.selected_format]
        item.available_codecs = []
        item.resolved_format_spec = ""
        return

    pool_r = _match_tier_streams(pool_c, item.selected_format) or _match_tier_streams(pool_c, "best")

    # Available codecs ONLY for this (container, resolution) slice!
    seen_codecs: list[str] = []
    for s in pool_r:
        if s["vcodec"] not in seen_codecs:
            seen_codecs.append(s["vcodec"])
    seen_codecs.sort(key=lambda c: (_CODEC_ORDER.get(c, 99), c))

    if len(seen_codecs) > 1:
        avail_codecs = [{"id": "auto", "label": "Auto"}] + [
            {"id": c, "label": _CODEC_LABELS.get(c, c.upper())} for c in seen_codecs
        ]
    elif len(seen_codecs) == 1:
        c = seen_codecs[0]
        avail_codecs = [{"id": c, "label": _CODEC_LABELS.get(c, c.upper())}]
    else:
        avail_codecs = []

    item.available_codecs = avail_codecs
    valid_codec_ids = {c["id"] for c in avail_codecs}
    if avail_codecs and item.selected_codec not in valid_codec_ids:
        item.selected_codec = avail_codecs[0]["id"]

    pool_rc = (
        pool_r
        if (not avail_codecs or item.selected_codec == "auto")
        else [s for s in pool_r if s["vcodec"] == item.selected_codec]
    ) or pool_r

    win_v = max(
        pool_rc,
        key=lambda s: (
            s.get("direct", 1),
            not s.get("estimated", True),
            s.get("fps", 30),
            s.get("tbr_kbps", 0),
            s.get("height", 0),
        ),
    )
    pair_audio = None if win_v.get("has_audio") else _pick_audio_for_container(audio_streams, win_v["ext"])

    item.fps = int(win_v.get("fps") or 0)
    item.bitrate_kbps = int(win_v.get("tbr_kbps") or 0) + (
        int(pair_audio.get("abr_kbps") or 0) if pair_audio else 0
    )

    if is_live:
        item.size_bytes = 0
        item.size_estimated = False
    else:
        v_sz = int(win_v.get("filesize") or 0)
        a_sz = int(pair_audio.get("filesize") or 0) if pair_audio else 0
        item.size_bytes = v_sz + a_sz
        item.size_estimated = bool(
            win_v.get("estimated", True)
            or v_sz == 0
            or (pair_audio is not None and pair_audio.get("estimated", True))
        )

    # Extension matching chosen container/streams
    if is_live:
        out_ext = ".ts"
    elif item.selected_container in ("mp4", "webm", "mkv"):
        out_ext = f".{item.selected_container}"
    elif win_v["ext"] == "webm" and (pair_audio is None or pair_audio["ext"] == "webm"):
        out_ext = ".webm"
    else:
        out_ext = ".mp4"
    item.filename = replace_media_ext(item.filename, out_ext)

    # Show exact resolved container on Auto when applicable (e.g. Auto (WebM))
    if item.selected_container == "auto" and item.available_containers:
        resolved_lbl = "WebM" if out_ext == ".webm" else out_ext.lstrip(".").upper()
        item.available_containers = [
            {**c, "label": f"Auto ({resolved_lbl})"} if c["id"] == "auto" else c
            for c in item.available_containers
        ]

    # Build exact yt-dlp format selector matching user's choice, with safe fallback
    v_id = win_v["format_id"]
    if pair_audio is not None:
        item.resolved_format_spec = f"{v_id}+{pair_audio['format_id']}/{v_id}+bestaudio/best"
    else:
        item.resolved_format_spec = f"{v_id}/best"

    # Also keep size_by_format populated for summary/compatibility
    sizes: dict[str, int] = {}
    for f_entry in item.formats:
        tid = f_entry["id"]
        if tid == "audio_mp3":
            sizes[tid] = int(duration * 320_000 / 8) if duration else 0
        elif tid == "audio_flac":
            best_a = audio_streams[0] if audio_streams else None
            sizes[tid] = int(best_a["filesize"] * 5.5) if (best_a and best_a.get("filesize")) else (int(duration * 850_000 / 8) if duration else 0)
        elif f_entry.get("available"):
            cand_list = _match_tier_streams(pool_c, tid)
            if cand_list:
                best_v = max(cand_list, key=lambda s: (s.get("fps", 30), s.get("tbr_kbps", 0)))
                aud = None if best_v.get("has_audio") else _pick_audio_for_container(audio_streams, best_v["ext"])
                sizes[tid] = int(best_v.get("filesize") or 0) + (int(aud.get("filesize") or 0) if aud else 0)
    if sizes:
        item.size_by_format = sizes


def estimate_media_sizes(info: dict[str, Any], duration: int) -> tuple[dict[str, int], bool]:
    """Estimate download size for standard quality presets from a yt-dlp info dict."""
    formats = info.get("formats") or []

    def fsize(f: dict[str, Any]) -> int:
        exact = f.get("filesize") or f.get("filesize_approx")
        if exact:
            return int(exact)
        tbr = f.get("tbr") or 0
        if tbr and duration:
            return int(float(tbr) * 1000 / 8 * duration)
        return 0

    videos = [f for f in formats if f.get("vcodec") not in (None, "none") and f.get("height")]
    audios = [f for f in formats if f.get("vcodec") in (None, "none") and f.get("acodec") not in (None, "none")]
    best_audio = max(audios, key=lambda f: (f.get("abr") or f.get("tbr") or 0), default=None)
    audio_size = fsize(best_audio) if best_audio else 0

    sizes: dict[str, int] = {}
    any_video_estimated = False
    if videos:
        for tid in ("best", "2160p", "1440p", "1080p", "720p", "480p", "360p", "240p", "144p"):
            band = _TIER_BANDS.get(tid)
            pool = videos if band is None else [f for f in videos if band[0] <= int(f["height"]) <= band[1]]
            if not pool and tid != "best":
                pool = [f for f in videos if int(f["height"]) <= (band[1] if band else 9999)] or [
                    min(videos, key=lambda f: int(f["height"]))
                ]
            if pool:
                pick = max(pool, key=lambda f: (int(f["height"]), f.get("tbr") or 0))
                size = fsize(pick)
                if not pick.get("filesize"):
                    any_video_estimated = True
                if size and pick.get("acodec") in (None, "none"):
                    size += audio_size
                    if best_audio and not best_audio.get("filesize"):
                        any_video_estimated = True
                if size:
                    sizes[tid] = size
    if duration:
        sizes["audio_mp3"] = int(duration * 320_000 / 8)
        sizes["audio_flac"] = int(audio_size * 5.5) if audio_size else int(duration * 850_000 / 8)
        for fid, kbps in _TYPICAL_VIDEO_KBPS.items():
            if fid not in sizes:
                sizes[fid] = int(duration * (kbps + 128) * 1000 / 8)
                any_video_estimated = True
    return sizes, any_video_estimated or not videos


def _apply_size_estimates(item: GrabbedItem, info: dict[str, Any], default_quality: str) -> None:
    """Populate media_streams, audio_streams, and resolve initial selection for a GrabbedItem."""
    if info.get("formats"):
        media_streams, audio_streams = extract_media_catalog(info)
        item.media_streams = media_streams
        item.audio_streams = audio_streams
        item.selected_format = default_quality
        resolve_grabbed_media_selection(item)
        return

    duration = int(info.get("duration") or 0)
    sizes, estimated = estimate_media_sizes(info, duration)
    if not sizes:
        return
    item.size_by_format = sizes
    item.size_estimated = estimated
    item.size_bytes = sizes.get(default_quality, item.size_bytes)


def _pick_thumbnail(info: dict[str, Any]) -> str:
    """Choose a widely compatible, fast-loading thumbnail URL (.jpg/.png preferred over .webp).

    Only absolute http(s) URLs are returned: `file://`, `data:` or other schemes would load local resources
    inside the UI's privileged WebView origin.
    """

    def _is_web_url(raw: Any) -> bool:
        s = str(raw or "").strip()
        try:
            p = urlparse(s)
        except ValueError:
            return False
        return (p.scheme or "").lower() in ("http", "https") and bool(p.hostname) and not _is_internal_url(s)

    thumbs = [t for t in (info.get("thumbnails") or []) if isinstance(t, dict) and _is_web_url(t.get("url"))]

    def score_thumb(t: dict[str, Any]) -> tuple[int, int, int]:
        u = str(t.get("url") or "").lower()
        is_raster = 1 if (".jpg" in u or ".jpeg" in u or ".png" in u) and ".webp" not in u else 0
        w = int(t.get("width") or 0)
        ideal_range = 1 if 320 <= w <= 1280 else 0
        # Closer to 640px width is quick & crisp inside a 42x42px card thumbnail
        return (is_raster, ideal_range, w if w <= 1280 else 1280 - (w // 100))

    if thumbs:
        best = max(thumbs, key=score_thumb)
        u = str(best.get("url") or "")
        if u:
            return u

    raw_thumb = str(info.get("thumbnail") or "")
    if raw_thumb and _is_web_url(raw_thumb):
        if "i.ytimg.com/vi_webp/" in raw_thumb and raw_thumb.endswith(".webp"):
            vid_id = raw_thumb.split("/vi_webp/", 1)[1].split("/", 1)[0]
            return f"https://i.ytimg.com/vi/{vid_id}/hqdefault.jpg"
        return raw_thumb

    vid = str(info.get("id") or "")
    ie = str(info.get("ie_key") or info.get("extractor_key") or "").lower()
    if vid and "youtube" in ie and re.match(r"^[a-zA-Z0-9_-]{11}$", vid):
        return f"https://i.ytimg.com/vi/{vid}/hqdefault.jpg"
    return ""


_MEDIA_EXTS = {
    ".mp4", ".webm", ".mkv", ".ts", ".mp3", ".flac", ".m4a", ".opus", ".ogg", ".wav", ".mov", ".flv", ".avi",
}


def replace_media_ext(filename: str, ext: str) -> str:
    """Safely swap only known media suffixes without mangling dotted titles or exceeding 215-byte NAME_MAX."""
    clean = sanitize_filename(filename, "media", unquote_name=False)
    p = PurePosixPath(clean)
    stem = clean[: -len(p.suffix)] if p.suffix.lower() in _MEDIA_EXTS else clean
    ext_bytes = ext.encode("utf-8")
    max_stem_bytes = max(16, 215 - len(ext_bytes))
    stem_b = stem.encode("utf-8")
    if len(stem_b) > max_stem_bytes:
        stem = stem_b[:max_stem_bytes].decode("utf-8", errors="ignore").rstrip(" .") or "media"
    return f"{stem}{ext}"


def _ydl_extract(
    url: str,
    cookie_opts: dict[str, str],
    *,
    proxy_url: str | None = None,
    local_address: str | None = None,
) -> tuple[dict[str, Any] | None, str]:
    logger = _SilentYdlLogger()
    ydl_opts: dict[str, Any] = {
        "quiet": True,
        "no_warnings": True,
        "logger": logger,
        "skip_download": True,
        "extract_flat": "in_playlist",
        "playlistend": 150,
        "socket_timeout": 30,
        "js_runtimes": detect_js_runtimes(),
        "remote_components": ["ejs:github"],
    }
    ff_bin = find_binary("ffmpeg")
    if ff_bin:
        ydl_opts["ffmpeg_location"] = ff_bin
    norm_proxy = _normalize_proxy_url(proxy_url)
    eff_local = str((local_address if local_address is not None else _ANALYZER_LOCAL_ADDRESS.get()) or "").strip()
    is_loop = _is_loopback_url(url)
    if norm_proxy and not is_loop:
        ydl_opts["proxy"] = norm_proxy
    else:
        if any(os.environ.get(v) for v in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")):
            ydl_opts["proxy"] = ""
        if eff_local and not is_loop:
            ydl_opts["source_address"] = eff_local
    if cookie_opts:
        ydl_opts.update(cookie_opts)
    try:
        with _YTDLP_EXTRACT_SEMAPHORE:
            with yt_dlp.YoutubeDL(ydl_opts) as ydl:
                ydl.save_cookies = lambda: None  # type: ignore[method-assign]
                info = ydl.extract_info(url, download=False)
        return info, _redact_proxy_error(logger.last_error, proxy_url)
    except Exception as exc:
        err = logger.last_error or str(exc)
        err = re.sub(r"^ERROR:\s*", "", err.strip())
        return None, _redact_proxy_error(err, proxy_url)


_extract_ytdlp_info = _ydl_extract


def _analyze_with_ytdlp(
    url: str,
    default_quality: str = "best",
    cookies_browser: str = "none",
    cookies_file: str = "",
    *,
    proxy_url: str | None = None,
) -> list[GrabbedItem]:
    """Use yt-dlp to extract single video/audio, livestream, or playlist entries."""
    if yt_dlp is None:
        return []

    cookie_opts = ydl_cookie_opts(cookies_browser, cookies_file)
    p_kw = {"proxy_url": proxy_url} if proxy_url else {}
    info, err_msg = _ydl_extract(url, cookie_opts, **p_kw)

    # If authenticated extraction failed on a public link, automatically retry once without cookies
    # (skip wasteful retry when yt-dlp already reported Unsupported URL)
    if info is None and cookie_opts and "unsupported url" not in (err_msg or "").lower():
        info_no_ck, err_no_ck = _ydl_extract(url, {}, **p_kw)
        if info_no_ck is not None:
            info = info_no_ck
            err_msg = ""
        elif err_no_ck:
            err_msg = f"{err_msg or err_no_ck}"

    if not info:
        if is_media_host(url):
            host = (urlparse(url).hostname or "Media").replace("www.", "")
            low_err = (err_msg or "").lower()
            can_verify = any(
                kw in low_err
                for kw in (
                    "sign in",
                    "bot",
                    "cookies",
                    "login",
                    "log in",
                    "age",
                    "403",
                    "429",
                    "cloudflare",
                    "captcha",
                    "challenge",
                    "private",
                    "members-only",
                    "confirm you're not a bot",
                )
            )
            return [
                GrabbedItem(
                    url=url,
                    resolved_url=url,
                    filename=filename_from_url(url),
                    package_name=host,
                    engine="ytdlp",
                    category="video",
                    selected=False,
                    can_open_browser=can_verify,
                    status="error",
                    error=err_msg or "Failed to extract media formats",
                )
            ]
        return []

    entries = info.get("entries")
    if entries is not None:
        pkg_name = sanitize_filename(info.get("title") or "Media Playlist", "Media Playlist")
        items: list[GrabbedItem] = []
        blocked_any_entry = False
        for entry in itertools.islice(entries, 150):
            if not entry:
                continue
            entry_url = str(entry.get("webpage_url") or entry.get("url") or "").strip()
            if not entry_url:
                continue
            if not entry_url.startswith(("http://", "https://")):
                ie_low = str(entry.get("ie_key") or "").lower()
                if "youtube" in ie_low and re.match(r"^[A-Za-z0-9_-]{11}$", entry_url):
                    entry_url = f"https://www.youtube.com/watch?v={entry_url}"
                else:
                    continue
            raw_entry_stream = str(entry.get("url") or "").strip()
            if _is_remote_to_loopback(url, entry_url) or (
                raw_entry_stream.startswith(("http://", "https://")) and _is_remote_to_loopback(url, raw_entry_stream)
            ):
                blocked_any_entry = True
                continue
            title = sanitize_filename(entry.get("title") or "media", "media")
            ext = "mp3" if default_quality == "audio_mp3" else ("flac" if default_quality == "audio_flac" else (entry.get("ext") or "mp4"))
            fname = title if title.lower().endswith(f".{ext}") else f"{title}.{ext}"
            category = "audio" if default_quality.startswith("audio_") else "video"
            thumb = _pick_thumbnail(entry)
            g_item = GrabbedItem(
                url=entry_url,
                resolved_url=entry_url,
                filename=fname,
                package_name=pkg_name,
                size_bytes=int(entry.get("filesize") or entry.get("filesize_approx") or 0),
                engine="ytdlp",
                category=category,
                thumbnail=thumb,
                duration=int(entry.get("duration") or 0),
                uploader=str(entry.get("uploader") or entry.get("channel") or info.get("uploader") or ""),
                formats=list(MEDIA_QUALITY_FORMATS),
                selected_format=default_quality,
                is_live=bool(entry.get("is_live")),
                was_live=bool(entry.get("was_live")),
                status="ready",
            )
            _apply_size_estimates(g_item, entry, default_quality)
            items.append(g_item)
        if not items and blocked_any_entry:
            return [
                _policy_error_item(
                    url,
                    "Blocked: the remote link redirects to a local (loopback) or internal network address.",
                )
            ]
        return items

    raw_webpage = str(info.get("webpage_url") or url).strip() or url
    raw_stream = str(info.get("url") or "").strip()
    if _is_remote_to_loopback(url, raw_webpage) or (
        raw_stream.startswith(("http://", "https://")) and _is_remote_to_loopback(url, raw_stream)
    ):
        return [
            _policy_error_item(
                url,
                "Blocked: the remote link redirects to a local (loopback) or internal network address.",
            )
        ]
    resolved_media_url = raw_webpage if _is_http_url(raw_webpage) else url
    is_live = bool(info.get("is_live"))
    was_live = bool(info.get("was_live"))
    title = sanitize_filename(info.get("title") or "media", "media")
    ext = (
        "mp3"
        if default_quality == "audio_mp3"
        else ("flac" if default_quality == "audio_flac" else ("ts" if is_live else (info.get("ext") or "mp4")))
    )
    fname = title if title.lower().endswith(f".{ext}") else f"{title}.{ext}"
    size_bytes = 0 if is_live else int(info.get("filesize") or info.get("filesize_approx") or 0)
    category = "audio" if (default_quality.startswith("audio_") or info.get("vcodec") == "none") else "video"
    thumb = _pick_thumbnail(info)
    uploader = str(info.get("uploader") or info.get("channel") or _safe_url_hostname(url))
    single = GrabbedItem(
        url=url,
        resolved_url=resolved_media_url,
        filename=fname,
        package_name=uploader or "Media Downloads",
        size_bytes=size_bytes,
        engine="ytdlp",
        category=category,
        thumbnail=thumb,
        duration=int(info.get("duration") or 0),
        uploader=uploader,
        formats=list(MEDIA_QUALITY_FORMATS),
        selected_format=default_quality,
        is_live=is_live,
        was_live=was_live,
        status="ready",
    )
    _apply_size_estimates(single, info, default_quality)
    return [single]


def _scrape_download_links(
    url: str,
    cookies: Any = None,
    *,
    proxy_url: str | None = None,
    allow_network_cache: bool = True,
) -> list[GrabbedItem]:
    """Scan a generic HTML page (directory listings, release pages, media tags) for files."""
    headers = {"User-Agent": USER_AGENT, "Referer": origin_referer(url)}
    try:
        with _make_analyzer_client(
            proxy_url=proxy_url,
            target_url=url,
            follow_redirects=True,
            timeout=httpx.Timeout(12.0, connect=8.0),
            headers=headers,
            cookies=cookies,
            **_loopback_guard_hooks(url),
        ) as client:
            with client.stream("GET", url) as resp:
                if resp.status_code >= 400:
                    return []
                ctype = (resp.headers.get("content-type") or "").lower()
                if "html" not in ctype:
                    return []
                chunks: list[bytes] = []
                tot = 0
                for part in resp.iter_bytes(chunk_size=65536):
                    if isinstance(part, (bytes, bytearray)):
                        chunks.append(bytes(part))
                        tot += len(part)
                        if tot >= 4 * 1024 * 1024:
                            break
                if chunks:
                    html_text = b"".join(chunks).decode(resp.encoding or "utf-8", errors="replace")
                elif not isinstance(resp, httpx.Response):
                    raw_t = getattr(resp, "text", "")
                    html_text = raw_t if isinstance(raw_t, str) else ""
                else:
                    html_text = ""
                if detect_captcha_or_challenge(html_text, resp.status_code):
                    return []
                base_url = str(resp.url)
                if _is_remote_to_loopback(url, base_url):
                    return []
                soup = BeautifulSoup(html_text, "lxml")
    except Exception:
        return []

    title_tag = soup.find("title")
    safe_host = _safe_url_hostname(url)
    page_title = sanitize_filename(
        title_tag.get_text(strip=True) if title_tag else safe_host,
        safe_host or "Web Page",
    )[:64]

    found_urls: list[str] = []
    found_magnets: list[str] = []
    seen: set[str] = set()

    for tag, attr in (
        ("a", "href"),
        ("a", "data-download-url"),
        ("button", "data-download-url"),
        ("video", "src"),
        ("audio", "src"),
        ("source", "src"),
    ):
        for el in soup.find_all(tag):
            raw_ref = el.get(attr)
            if not raw_ref or not isinstance(raw_ref, str):
                continue
            raw_ref = raw_ref.strip()
            if raw_ref.lower().startswith(("#", "javascript:", "mailto:", "data:")):
                continue
            if raw_ref.lower().startswith("magnet:?"):
                if raw_ref not in seen:
                    seen.add(raw_ref)
                    found_magnets.append(raw_ref)
                continue
            abs_url = normalize_share_url(urljoin(base_url, raw_ref))
            if abs_url in seen or not _is_scrapable_link(url, abs_url):
                continue
            has_dl_attr = tag == "a" and el.has_attr("download")
            ext_low = PurePosixPath(unquote(urlparse(abs_url).path)).suffix.lower()
            if ext_low in _DEEP_SCAN_SKIP_EXTS and not (has_dl_attr or attr == "data-download-url"):
                continue
            is_deep_fh = False
            if is_file_host(abs_url):
                p_abs = urlparse(abs_url)
                h_abs = (p_abs.hostname or "").lower()
                path_abs = (p_abs.path or "").strip()
                path_low = path_abs.lower()
                segs = [s for s in path_abs.split("/") if s]
                nav_words = {"login", "signin", "signup", "register", "pricing", "premium", "terms", "privacy", "about", "contact", "faq", "help", "dmca", "support", "blog", "api"}
                if h_abs in ("mega.nz", "mega.co.nz") or h_abs.endswith((".mega.nz", ".mega.co.nz")):
                    # Only stage direct MEGA single-file links (never folders or homepage)
                    is_deep_fh = ("/file/" in path_low or p_abs.fragment.startswith("!")) and "/folder/" not in path_low and bool(p_abs.fragment)
                elif h_abs in ("github.com", "www.github.com", "gitlab.com", "codeberg.org") or h_abs.endswith(".gitlab.com"):
                    # Only stage concrete downloadable repo artifacts/files, never repo homepages
                    is_deep_fh = any(tok in path_low for tok in ("/releases/download/", "/archive/", "/raw/", "/-/raw/", "/blob/", "/-/blob/", "/src/branch/"))
                elif path_low.startswith(("/api/file/", "/api/download/")) and not path_low.endswith(("/info", "/thumbnail", "/preview")):
                    is_deep_fh = True
                elif (h_abs == "1fichier.com" or h_abs.endswith(".1fichier.com")) and bool(p_abs.query):
                    is_deep_fh = True
                elif segs and segs[0].lower() not in nav_words:
                    # Skip multi-file folder/album links that cannot be fetched as a single HTTP object
                    if not any(tok in path_low for tok in ("/folder/", "/folders/", "/album/", "/a/")):
                        is_deep_fh = True
            if is_direct_extension(abs_url) or has_dl_attr or attr == "data-download-url" or is_deep_fh:
                seen.add(abs_url)
                found_urls.append(abs_url)

    # Check <meta http-equiv="refresh" content="0;url=..."> direct binary redirects
    for meta in soup.find_all("meta", attrs={"http-equiv": re.compile(r"^refresh$", re.I)}):
        content = str(meta.get("content") or "")
        m = re.search(r"url\s*=\s*['\"]?([^'\";\s]+)", content, re.I)
        if m:
            abs_u = normalize_share_url(urljoin(base_url, html_lib.unescape(m.group(1))))
            if abs_u not in seen and is_direct_extension(abs_u) and _is_scrapable_link(url, abs_u):
                seen.add(abs_u)
                found_urls.append(abs_u)

    items: list[GrabbedItem] = []
    for mag in found_magnets[:15]:
        try:
            for mt in _call_analyze_torrent_source(mag, proxy_url=proxy_url, allow_network_cache=allow_network_cache):
                mt.package_name = page_title
                items.append(mt)
        except Exception:
            continue
    for link in found_urls[:100]:
        p_link = urlparse(link)
        h_link = (p_link.hostname or "").lower()
        is_mega_link = h_link in ("mega.nz", "mega.co.nz") or h_link.endswith((".mega.nz", ".mega.co.nz"))
        fname = filename_from_url(link)
        if is_mega_link and (fname in ("", "file", "download") or fname.lower() == h_link):
            fname = "MEGA File"
        elif fname.lower() == h_link and is_file_host(link):
            hkey = host_key_from_url(link) or h_link.split(".")[0]
            fname = f"{hkey}_download"
        eng = "mega" if is_mega_link else "http"
        _rank, tier = classify_host_speed(link, engine=eng)
        items.append(
            GrabbedItem(
                url=link,
                resolved_url="" if is_mega_link else link,
                filename=fname,
                package_name=page_title,
                size_bytes=0,
                engine=eng,
                category=infer_category(fname),
                formats=[{"id": "best", "label": "MEGA" if is_mega_link else "Direct File", "ext": Path(fname).suffix.lstrip(".")}],
                selected_format="best",
                extra_headers={} if is_mega_link else {"Referer": base_url},
                host_key=host_key_from_url(link),
                speed_tier=tier,
                status="ready",
            )
        )
    items.sort(key=lambda it: classify_host_speed(it.url, engine=it.engine)[0])
    return items


deep_scan_webpage = _scrape_download_links


def _is_scrapable_link(page_url: str, link: str) -> bool:
    """Only http(s) links (case-insensitive) are scrapable, and a remote page may never point at loopback."""
    try:
        scheme = (urlparse(link).scheme or "").lower()
    except ValueError:
        return False
    return scheme in ("http", "https") and not _is_remote_to_loopback(page_url, link)


def _call_is_debrid_supported(
    url: str,
    provider: str,
    api_key: str = "",
    *,
    proxy_url: str | None = None,
) -> bool | None:
    if proxy_url:
        try:
            return is_debrid_supported_host(url, provider, api_key, proxy_url=proxy_url)  # type: ignore[call-arg]
        except TypeError as exc:
            if "unexpected keyword argument" not in str(exc):
                raise
    return is_debrid_supported_host(url, provider, api_key)


def _call_unrestrict_debrid(
    provider: str,
    api_key: str,
    url: str,
    *,
    proxy_url: str | None = None,
) -> GrabbedItem | None:
    if proxy_url:
        try:
            return unrestrict_link(provider, api_key, url, proxy_url=proxy_url)
        except TypeError as exc:
            if "unexpected keyword argument" not in str(exc):
                raise
    return unrestrict_link(provider, api_key, url)


def analyze_url(
    url: str,
    deep_page_scan: bool = True,
    default_quality: str = "best",
    cookies_browser: str = "none",
    cookies_file: str = "",
    debrid_provider: str = "none",
    debrid_api_key: str = "",
    *,
    proxy_url: str | None = None,
    local_address: str | None = None,
    proxy_bypass_debrid: bool = True,
    debrid_only: bool = False,
    allow_magnet_cache: bool = True,
    allow_direct_ftp: bool = True,
    proxy_required_check: Any = None,
) -> list[GrabbedItem]:
    """Analyze any URL (HTTP/HTTPS, FTP/FTPS, Data URI, Magnet/.torrent, File Hosts, Media, Webpage) into GrabbedItems.

    `proxy_required_check(url) -> bool` (Always-Proxy policy) makes analysis fail closed when redirect unwrapping
    lands on a host/scheme that requires a proxy while no `proxy_url` is active.
    """
    token = _ANALYZER_LOCAL_ADDRESS.set(str(local_address).strip() if local_address else None)
    try:
        results = _analyze_url_impl(
            url,
            deep_page_scan=deep_page_scan,
            default_quality=default_quality,
            cookies_browser=cookies_browser,
            cookies_file=cookies_file,
            debrid_provider=debrid_provider,
            debrid_api_key=debrid_api_key,
            proxy_url=proxy_url,
            local_address=local_address,
            proxy_bypass_debrid=proxy_bypass_debrid,
            debrid_only=debrid_only,
            allow_magnet_cache=allow_magnet_cache,
            allow_direct_ftp=allow_direct_ftp,
            proxy_required_check=proxy_required_check,
        )
    finally:
        _ANALYZER_LOCAL_ADDRESS.reset(token)
    for it in results:
        if not it.speed_tier:
            is_deb = it.status != "error" and (
                it.package_name.startswith("Debrid (")
                or any(f.get("label") == "Debrid Direct" for f in (it.formats or []))
            )
            it.speed_tier = classify_host_speed(it.url, is_debrid=is_deb, engine=it.engine)[1]
    return results


def _resolve_local_torrent_candidate(raw: str) -> Path | None:
    """Resolve a local `.torrent` path or `file://` URI if it exists on disk, else return `None`."""
    s = (raw or "").strip()
    if not s:
        return None
    low = s.lower()
    if low.startswith(("http://", "https://", "hxxp://", "hxxps://", "ftp://", "ftps://", "magnet:", "data:")):
        return None
    if "://" in s and not low.startswith("file://"):
        return None
    try:
        resolver = getattr(_torrent_engine, "_resolve_local_torrent_path", None)
        if callable(resolver):
            cand = Path(resolver(s))
        elif low.startswith("file:"):
            parsed = urlparse(s)
            netloc = unquote(parsed.netloc or "")
            path_part = unquote(parsed.path or "")
            if re.match(r"^[A-Za-z]:$", netloc):
                cand = Path(f"{netloc}{path_part}")
            elif re.match(r"^/[A-Za-z][:|][\\/]", path_part):
                cand = Path(f"{path_part[1]}:{path_part[3:]}")
            elif netloc and netloc.lower() != "localhost":
                cand = Path(f"\\\\{netloc}{path_part.replace('/', '\\')}" if os.name == "nt" else f"//{netloc}{path_part}")
            else:
                cand = Path(path_part)
        else:
            cand = Path(s)
        if cand.suffix.lower() != ".torrent":
            return None
        return cand if cand.is_file() else None
    except OSError:
        return None


def _is_local_torrent_file(raw: str) -> bool:
    return _resolve_local_torrent_candidate(raw) is not None


def _policy_error_item(url: str, message: str) -> GrabbedItem:
    return GrabbedItem(
        url=url,
        resolved_url=url,
        filename=filename_from_url(url) or "blocked_link",
        package_name=urlparse(url).hostname or "Blocked Link",
        size_bytes=0,
        engine="http",
        category="other",
        selected=False,
        status="error",
        error=message,
    )


def _analyze_url_impl(
    url: str,
    deep_page_scan: bool = True,
    default_quality: str = "best",
    cookies_browser: str = "none",
    cookies_file: str = "",
    debrid_provider: str = "none",
    debrid_api_key: str = "",
    *,
    proxy_url: str | None = None,
    local_address: str | None = None,
    proxy_bypass_debrid: bool = True,
    debrid_only: bool = False,
    allow_magnet_cache: bool = True,
    allow_direct_ftp: bool = True,
    proxy_required_check: Any = None,
) -> list[GrabbedItem]:
    p_kw = {"proxy_url": proxy_url} if proxy_url else {}
    la_kw = {"local_address": local_address} if local_address else {}
    deb_proxy = proxy_url if not proxy_bypass_debrid else None
    if str(url or "").lower().startswith(("http://", "https://")):
        try:
            if callable_accepts_kwarg(unwrap_static_redirects, "raise_on_blocked"):
                static_unwrapped = unwrap_static_redirects(url, raise_on_blocked=True)
            else:
                static_unwrapped = unwrap_static_redirects(url)
        except LoopbackRedirectBlocked:
            return [
                _policy_error_item(
                    url,
                    "Blocked: the remote link redirects to a local (loopback) or internal network address.",
                )
            ]
        if static_unwrapped and static_unwrapped != url:
            if _is_remote_to_loopback(url, static_unwrapped):
                return [
                    _policy_error_item(
                        url,
                        "Blocked: the remote link redirects to a local (loopback) or internal network address.",
                    )
                ]
            if not debrid_only and not proxy_url and callable(proxy_required_check):
                try:
                    dest_needs_proxy = bool(proxy_required_check(static_unwrapped))
                except Exception:
                    dest_needs_proxy = True
                if dest_needs_proxy:
                    return [
                        _policy_error_item(
                            url,
                            "Always-Proxy mode blocked this link: it redirects to a host that must be proxied, "
                            "but no proxy route is active for the original link.",
                        )
                    ]
            url = static_unwrapped
    if debrid_only:
        # Fail-closed Direct-Debrid path under always_proxy when no healthy proxy exists:
        # NEVER probe/scrape/resolve the target origin over the real IP; only query the Debrid API if configured.
        if debrid_provider and debrid_provider != "none" and debrid_api_key.strip():
            if (
                is_debrid_only_host(url)
                or is_file_host(url)
                or _call_is_debrid_supported(url, debrid_provider, debrid_api_key, proxy_url=deb_proxy)
            ):
                deb_item = _call_unrestrict_debrid(debrid_provider, debrid_api_key, url, proxy_url=deb_proxy)
                if deb_item is not None and deb_item.status == "ready":
                    return [deb_item]
        return []
    low = url.lower()
    if low.startswith("data:"):
        return _analyze_data_uri(url)

    if low.startswith("magnet:"):
        return _call_analyze_torrent_source(url, proxy_url=proxy_url, allow_network_cache=allow_magnet_cache)

    local_tor_path = _resolve_local_torrent_candidate(url)
    if local_tor_path is not None:
        tor_fname = sanitize_filename(local_tor_path.name, "download.torrent")
        try:
            st_size = local_tor_path.stat().st_size
        except OSError as exc:
            return [
                GrabbedItem(
                    url=url,
                    resolved_url=str(local_tor_path),
                    filename=tor_fname,
                    package_name="BitTorrent",
                    size_bytes=0,
                    engine="torrent",
                    category="other",
                    selected=False,
                    status="error",
                    error=f"Could not read .torrent file: {exc}",
                )
            ]
        if st_size > MAX_TORRENT_ANALYSIS_BYTES:
            return [
                GrabbedItem(
                    url=url,
                    resolved_url=str(local_tor_path),
                    filename=tor_fname,
                    package_name="BitTorrent",
                    size_bytes=0,
                    engine="torrent",
                    category="other",
                    selected=False,
                    status="error",
                    error="Torrent file exceeds 32 MB limit.",
                )
            ]
        try:
            with local_tor_path.open("rb") as fh:
                raw_tor = fh.read(MAX_TORRENT_ANALYSIS_BYTES + 1)
        except OSError as exc:
            return [
                GrabbedItem(
                    url=url,
                    resolved_url=str(local_tor_path),
                    filename=tor_fname,
                    package_name="BitTorrent",
                    size_bytes=0,
                    engine="torrent",
                    category="other",
                    selected=False,
                    status="error",
                    error=f"Could not read .torrent file: {exc}",
                )
            ]
        if len(raw_tor) > MAX_TORRENT_ANALYSIS_BYTES:
            return [
                GrabbedItem(
                    url=url,
                    resolved_url=str(local_tor_path),
                    filename=tor_fname,
                    package_name="BitTorrent",
                    size_bytes=0,
                    engine="torrent",
                    category="other",
                    selected=False,
                    status="error",
                    error="Torrent file exceeds 32 MB limit.",
                )
            ]
        return _call_analyze_torrent_source(url, raw_bytes=raw_tor, proxy_url=proxy_url)

    parsed_orig = urlparse(url)
    if parsed_orig.scheme.lower() in ("ftp", "ftps"):
        if not allow_direct_ftp:
            return [
                GrabbedItem(
                    url=url,
                    resolved_url=url,
                    filename=filename_from_url(url) or "ftp_file",
                    package_name="FTP",
                    size_bytes=0,
                    engine="ftp",
                    category="other",
                    selected=False,
                    status="error",
                    error="Always-Proxy mode blocks direct FTP/FTPS connections to prevent real-IP leaks. Switch Proxy Mode to Auto-Rotate or Off, or exclude this host in Proxy Hosts Filter.",
                )
            ]
        return _analyze_ftp(url)

    host_orig = (parsed_orig.hostname or "").lower()
    if host_orig in ("mega.nz", "mega.co.nz") or host_orig.endswith((".mega.nz", ".mega.co.nz")):
        has_debrid = bool(debrid_provider and debrid_provider != "none" and debrid_api_key.strip())
        try:
            try:
                mega_items = resolve_mega_url(url, **p_kw, **la_kw)
            except TypeError as exc:
                if "local_address" not in str(exc):
                    raise
                mega_items = resolve_mega_url(url, **p_kw)
        except MegaQuotaExceeded as exc:
            if has_debrid:
                deb_mega = unrestrict_link(debrid_provider, debrid_api_key, url, proxy_url=deb_proxy)
                if deb_mega is not None and deb_mega.status == "ready":
                    return [deb_mega]
            return [
                GrabbedItem(
                    url=url,
                    resolved_url=url,
                    filename="mega_download",
                    package_name="MEGA",
                    size_bytes=0,
                    engine="mega",
                    category="other",
                    selected=False,
                    status="error",
                    error=str(exc),
                    host_key="mega",
                )
            ]
        if (
            has_debrid
            and mega_items
            and all(it.status == "error" for it in mega_items)
            and any("quota" in (it.error or "").lower() or "bandwidth" in (it.error or "").lower() for it in mega_items)
        ):
            deb_mega = unrestrict_link(debrid_provider, debrid_api_key, url, proxy_url=deb_proxy)
            if deb_mega is not None and deb_mega.status == "ready":
                return [deb_mega]
        return mega_items

    # Fast-path direct known video/audio hosts before eagerly parsing HTTP cookie jars (yt-dlp uses ydl_cookie_opts),
    # except outbound redirectors such as l.facebook.com / l.instagram.com / out.reddit.com which must unwrap first.
    if is_media_host(url) and not is_file_host(url) and not _should_check_query_redirect(url):
        return _analyze_with_ytdlp(
            url,
            default_quality=default_quality,
            cookies_browser=cookies_browser,
            cookies_file=cookies_file,
            **p_kw,
        )

    cookie_jar = load_cookie_jar(cookies_browser, cookies_file)

    unwrap_kw: dict[str, Any] = dict(p_kw)
    if callable(proxy_required_check) and callable_accepts_kwarg(unwrap_redirect_chain, "proxy_required_check"):
        unwrap_kw["proxy_required_check"] = proxy_required_check
    if callable_accepts_kwarg(unwrap_redirect_chain, "raise_on_blocked"):
        unwrap_kw["raise_on_blocked"] = True
    pre_unwrap_url = url
    try:
        unwrapped_url, is_ad_gate = unwrap_redirect_chain(url, cookies=cookie_jar, **unwrap_kw)
    except LoopbackRedirectBlocked:
        return [
            _policy_error_item(
                pre_unwrap_url,
                "Blocked: the remote link redirects to a local (loopback) or internal network address.",
            )
        ]
    if _is_remote_to_loopback(pre_unwrap_url, unwrapped_url):
        return [
            _policy_error_item(
                pre_unwrap_url,
                "Blocked: the remote link redirects to a local (loopback) or internal network address.",
            )
        ]
    if unwrapped_url != pre_unwrap_url and not proxy_url and callable(proxy_required_check):
        try:
            dest_needs_proxy = bool(proxy_required_check(unwrapped_url))
        except Exception:
            dest_needs_proxy = True
        if dest_needs_proxy:
            # Fail closed: the redirect destination requires a proxy under Always-Proxy, but none is active
            return [
                _policy_error_item(
                    pre_unwrap_url,
                    "Always-Proxy mode blocked this link: it redirects to a host that must be proxied, "
                    "but no proxy route is active for the original link.",
                )
            ]
    if is_ad_gate:
        return [
            GrabbedItem(
                url=unwrapped_url,
                resolved_url=unwrapped_url,
                filename=filename_from_url(unwrapped_url) or "redirect_link",
                package_name="Link Redirector",
                size_bytes=0,
                engine="http",
                category="other",
                selected=False,
                status="error",
                can_open_browser=True,
                error="Interactive ad-redirect link — click 'Verify in App' to follow the chain until the final download URL is captured automatically.",
            )
        ]
    url = unwrapped_url
    low_unwrapped = url.lower()
    if low_unwrapped.startswith("magnet:"):
        return _call_analyze_torrent_source(url, proxy_url=proxy_url, allow_network_cache=allow_magnet_cache)
    if low_unwrapped.startswith(("ftp://", "ftps://")):
        if not allow_direct_ftp:
            return [
                GrabbedItem(
                    url=url,
                    resolved_url=url,
                    filename=filename_from_url(url) or "ftp_file",
                    package_name="FTP",
                    size_bytes=0,
                    engine="ftp",
                    category="other",
                    selected=False,
                    status="error",
                    error="Always-Proxy mode blocks direct FTP/FTPS connections to prevent real-IP leaks. Switch Proxy Mode to Auto-Rotate or Off, or exclude this host in Proxy Hosts Filter.",
                )
            ]
        return _analyze_ftp(url)

    # 1. Dedicated file host resolvers (MEGA, MediaFire, Google Drive, GoFile, Pixeldrain, Yandex, pCloud, Debrid, etc.)
    try:
        rfh_kw = {**p_kw, **la_kw, **({"proxy_bypass_debrid": False} if not proxy_bypass_debrid else {})}
        try:
            host_items = resolve_file_host(
                url,
                debrid_provider=debrid_provider,
                debrid_api_key=debrid_api_key,
                cookies=cookie_jar,
                **rfh_kw,
            )
        except TypeError as exc:
            if "proxy_bypass_debrid" not in str(exc) and "local_address" not in str(exc):
                raise
            host_items = resolve_file_host(
                url,
                debrid_provider=debrid_provider,
                debrid_api_key=debrid_api_key,
                cookies=cookie_jar,
                **p_kw,
            )
    except HostCooldownDetected as cd_exc:
        return [
            GrabbedItem(
                url=url,
                resolved_url=url,
                filename=filename_from_url(url),
                package_name=urlparse(url).hostname or cd_exc.host_key or "File Host",
                size_bytes=0,
                engine="http",
                category="other",
                selected=False,
                host_key=cd_exc.host_key or host_key_from_url(url),
                can_open_browser=True,
                status="error",
                error=str(cd_exc),
            )
        ]
    if host_items:
        return host_items

    # 2. Known video/audio/livestream platforms go straight to yt-dlp (and never fall back to HTTP 'watch')
    if is_media_host(url):
        return _analyze_with_ytdlp(
            url,
            default_quality=default_quality,
            cookies_browser=cookies_browser,
            cookies_file=cookies_file,
            **p_kw,
        )

    has_debrid = bool(debrid_provider and debrid_provider != "none" and (debrid_api_key or "").strip())
    effective_url = normalize_share_url(url)
    parsed = urlparse(effective_url)
    host_pkg = _safe_url_hostname(effective_url) or _safe_url_hostname(url) or "Direct Downloads"

    # 3. Streaming manifests (.m3u8/.mpd)
    path_lower = unquote(parsed.path).lower()
    if path_lower.endswith((".m3u8", ".mpd")):
        media_items = _analyze_with_ytdlp(
            effective_url,
            default_quality=default_quality,
            cookies_browser=cookies_browser,
            cookies_file=cookies_file,
            **p_kw,
        )
        if media_items:
            return media_items

    probe: dict[str, Any] | None = None
    probe_exc: Exception | None = None
    try:
        probe = _call_probe_http(effective_url, cookies=cookie_jar, proxy_url=proxy_url)
    except Exception as exc:
        probe = None
        probe_exc = exc
    if isinstance(probe_exc, LoopbackRedirectBlocked) or (
        probe is not None and _is_remote_to_loopback(effective_url, str(probe.get("resolved_url") or ""))
    ):
        return [
            _policy_error_item(
                url,
                "Blocked: the remote link redirects to a local (loopback) or internal network address.",
            )
        ]

    # If host is completely unreachable (DNS/connection/TLS error), try Debrid if supported, else fail honestly
    if probe is None and probe_exc is not None:
        if has_debrid and _call_is_debrid_supported(url, debrid_provider, debrid_api_key, proxy_url=deb_proxy) is True:
            deb_item = _call_unrestrict_debrid(debrid_provider, debrid_api_key, url, proxy_url=deb_proxy)
            if deb_item is not None and deb_item.status == "ready":
                return [deb_item]
        err_fname = filename_from_url(effective_url)
        clean_probe_err = _redact_proxy_error(str(probe_exc), proxy_url)[:180]
        return [
            GrabbedItem(
                url=url,
                resolved_url=effective_url,
                filename=err_fname,
                package_name=host_pkg,
                size_bytes=0,
                engine="http",
                category=infer_category(err_fname),
                selected=False,
                status="error",
                can_open_browser=True,
                error=f"Could not connect to server ({clean_probe_err}). Check your connection or try 'Verify in App'.",
            )
        ]

    # 4. Direct binary/file download
    if probe is not None:
        is_direct_file = (
            probe["is_attachment"]
            or (probe["content_type"] and not probe["is_html"])
            or is_direct_extension(probe["resolved_url"])
        )
        if is_direct_file and not probe["is_html"] and probe["status_code"] < 400:
            fname = probe["filename"]
            is_torrent_http = (
                probe["content_type"] == "application/x-bittorrent"
                or fname.lower().endswith(".torrent")
            ) and int(probe["content_length"] or 0) <= MAX_TORRENT_ANALYSIS_BYTES
            if is_torrent_http:
                try:
                    with _make_analyzer_client(
                        proxy_url=proxy_url,
                        target_url=probe["resolved_url"],
                        follow_redirects=True,
                        timeout=httpx.Timeout(12.0, connect=6.0),
                        headers={"User-Agent": USER_AGENT},
                        cookies=cookie_jar,
                        **_loopback_guard_hooks(effective_url),
                    ) as t_client:
                        # Stream with a hard 32 MiB cap + bencode dict header check: servers that omit/lie
                        # about Content-Length or stream non-torrent bodies must never buffer unbounded RAM.
                        torrent_cap = MAX_TORRENT_ANALYSIS_BYTES
                        t_body = bytearray()
                        t_ok = False
                        checked_bencode_head = False
                        with t_client.stream("GET", probe["resolved_url"]) as t_resp:
                            if t_resp.status_code < 400:
                                t_ok = True
                                for t_part in t_resp.iter_bytes(chunk_size=65536):
                                    if not t_part:
                                        continue
                                    t_body.extend(t_part)
                                    if not checked_bencode_head:
                                        head = bytes(t_body[:64]).lstrip()
                                        if head:
                                            checked_bencode_head = True
                                            if not head.startswith(b"d"):
                                                t_ok = False
                                                break
                                    if len(t_body) > torrent_cap:
                                        t_ok = False
                                        break
                        if t_ok and t_body:
                            return _call_analyze_torrent_source(
                                probe["resolved_url"],
                                raw_bytes=bytes(t_body),
                                proxy_url=proxy_url,
                            )
                except LoopbackRedirectBlocked:
                    return [
                        _policy_error_item(
                            url,
                            "Blocked: the remote link redirects to a local (loopback) or internal network address.",
                        )
                    ]
                except Exception:
                    pass
            cat = infer_category(fname, probe["content_type"])
            return [
                GrabbedItem(
                    url=url,
                    resolved_url=probe["resolved_url"],
                    filename=fname,
                    package_name=host_pkg,
                    size_bytes=int(probe["content_length"] or 0),
                    engine="http",
                    category=cat,
                    formats=[{"id": "best", "label": "Original File", "ext": Path(fname).suffix.lstrip(".")}],
                    selected_format="best",
                    supports_range=bool(probe["supports_range"]),
                    host_key=host_key_from_url(probe["resolved_url"] or url),
                    status="ready",
                )
            ]

    # 4b. Debrid fast-path for supported non-hardcoded hosters (e.g. XFileSharing .html or Cloudflare 403/503 gates)
    debrid_match = (
        _call_is_debrid_supported(url, debrid_provider, debrid_api_key, proxy_url=deb_proxy)
        if has_debrid
        else False
    )
    if has_debrid and debrid_match is True:
        deb_item = _call_unrestrict_debrid(debrid_provider, debrid_api_key, url, proxy_url=deb_proxy)
        if deb_item is not None and deb_item.status == "ready":
            return [deb_item]

    # 5. yt-dlp universal media extractor (other 1000+ supported sites)
    # Short-circuit definite dead HTTP errors and obvious binary file extensions before spawning yt-dlp
    probe_code = int(probe.get("status_code") or 200) if probe is not None else 200
    is_non_media_binary = PurePosixPath(path_lower).suffix in _NON_MEDIA_BINARY_EXTS
    if probe_code not in (404, 410, 451, 500, 502, 504) and not is_non_media_binary:
        media_items = _analyze_with_ytdlp(
            url,
            default_quality=default_quality,
            cookies_browser=cookies_browser,
            cookies_file=cookies_file,
            **p_kw,
        )
        if media_items:
            return media_items

    # 6. Deep HTML page scraping for downloadable assets
    if deep_page_scan and (probe is None or probe["is_html"]):
        scraped = _scrape_download_links(
            effective_url,
            cookies=cookie_jar,
            **p_kw,
            **({} if allow_magnet_cache else {"allow_network_cache": False}),
        )
        if scraped:
            return scraped

    # 7. Reject HTTP 4xx/5xx error responses and unextracted HTML webpages
    fallback_name = probe["filename"] if probe else filename_from_url(effective_url)
    if probe is not None and probe.get("status_code", 200) >= 400:
        code = int(probe["status_code"])
        can_verify = code in (401, 403, 429, 503)
        if can_verify and has_debrid and debrid_match is None:
            deb_item = _call_unrestrict_debrid(debrid_provider, debrid_api_key, url, proxy_url=deb_proxy)
            if deb_item is not None and deb_item.status == "ready":
                return [deb_item]
        return [
            GrabbedItem(
                url=url,
                resolved_url=probe["resolved_url"],
                filename=fallback_name,
                package_name=host_pkg,
                size_bytes=0,
                engine="http",
                category=infer_category(fallback_name),
                selected=False,
                status="error",
                can_open_browser=can_verify,
                error=(
                    f"Server returned HTTP {code} — click 'Verify in App' to authenticate or complete verification."
                    if can_verify
                    else f"Server returned HTTP {code} (file unavailable)."
                ),
            )
        ]
    if probe is not None and probe.get("is_html"):
        if has_debrid and debrid_match is None:
            deb_item = _call_unrestrict_debrid(debrid_provider, debrid_api_key, url, proxy_url=deb_proxy)
            if deb_item is not None and deb_item.status == "ready":
                return [deb_item]
        if not unquote(urlparse(effective_url).path).lower().endswith((".html", ".htm", ".xhtml")):
            return [
                GrabbedItem(
                    url=url,
                    resolved_url=probe["resolved_url"],
                    filename=fallback_name,
                    package_name=host_pkg,
                    size_bytes=0,
                    engine="http",
                    category=infer_category(fallback_name),
                    selected=False,
                    status="error",
                    can_open_browser=True,
                    error="Page is an HTML webpage with no direct download link detected — click 'Verify in App' to trigger and capture the download.",
                )
            ]

    return [
        GrabbedItem(
            url=url,
            resolved_url=probe["resolved_url"] if probe else effective_url,
            filename=fallback_name,
            package_name=host_pkg,
            size_bytes=int(probe["content_length"] or 0) if probe else 0,
            engine="http",
            category=infer_category(fallback_name, probe["content_type"] if probe else ""),
            formats=[{"id": "best", "label": "Original File", "ext": Path(fallback_name).suffix.lstrip(".")}],
            selected_format="best",
            supports_range=bool(probe["supports_range"]) if probe else False,
            status="ready",
        )
    ]


_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)


def get_engine_status(
    preferred_torrent_engine: str = "auto",
    *,
    bt_info: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Return installed engines and CLI tools for Help -> Supported Engines."""
    runtimes = detect_js_runtimes()
    js_label = ", ".join(f"{k} ({Path(v['path']).name})" for k, v in runtimes.items()) if runtimes else "Missing"

    engines: list[dict[str, Any]] = [
        {
            "name": "Multi-Chunk HTTP/HTTPS + 30+ Host Resolvers",
            "available": True,
            "version": f"httpx {httpx.__version__} (MEGA, MediaFire, GDrive, GoFile, Pixeldrain, Yandex, pCloud, SwissTransfer, + Debrid)",
            "role": "Segmented downloads, Range resume, FTP/FTPS, Base64 & dedicated host extractors",
        }
    ]

    try:
        import cryptography  # type: ignore[import-untyped]
        crypto_ver = getattr(cryptography, "__version__", "installed")
        crypto_ok = True
    except ImportError:
        crypto_ver = "Not installed (pip install cryptography)"
        crypto_ok = False
    engines.append(
        {
            "name": "MEGA Native AES-CTR Engine",
            "available": crypto_ok,
            "version": crypto_ver,
            "role": "Streaming decryption & Range resume for mega.nz files and folders",
        }
    )

    if bt_info is None:
        bt_info = detect_torrent_engines(preferred_torrent_engine)
    bt_engines = bt_info["engines"]
    active_id = bt_info["active_engine"]
    active_bt = next((e for e in bt_engines if e["id"] == active_id), None)
    avail_bts = [e for e in bt_engines if e["available"]]
    sys_libs = bt_info.get("system_libs") or {}

    if active_bt:
        extra_cnt = max(0, len(avail_bts) - 1)
        extra_suffix = f" (+ {extra_cnt} more available)" if extra_cnt else ""
        bt_role = active_bt.get("note") or "Magnet links & .torrent downloads with DHT, PEX & seed control"
        engines.append(
            {
                "name": f"BitTorrent Engine ({active_bt['short_name']})",
                "available": True,
                "version": f"{active_bt['version']}{extra_suffix}",
                "role": bt_role,
            }
        )
    else:
        missing_notes: list[str] = []
        if sys_libs.get("rasterbar_so"):
            missing_notes.append("libtorrent-rasterbar C++ lib found without python3-libtorrent")
        if sys_libs.get("rakshasa_so"):
            missing_notes.append("libtorrent-rakshasa C++ lib found without rtorrent")
        default_bt_missing = (
            "Missing (install libtorrent, qBittorrent, Transmission, or aria2)"
            if sys.platform == "win32"
            else "Missing (install libtorrent, qbittorrent-nox, transmission, rtorrent, or aria2)"
        )
        ver_msg = "; ".join(missing_notes) if missing_notes else default_bt_missing
        engines.append(
            {
                "name": "BitTorrent Engine (None Installed)",
                "available": False,
                "version": ver_msg,
                "role": "Magnet links & .torrent downloads (supports libtorrent-rasterbar, qBittorrent, Transmission, rTorrent/rakshasa, aria2c)",
            }
        )

    if yt_dlp is not None:
        yt_ver = getattr(getattr(yt_dlp, "version", None), "__version__", "installed")
        engines.append(
            {
                "name": "yt-dlp Universal Media Extractor",
                "available": True,
                "version": str(yt_ver),
                "role": "1,000+ video/audio sites, livestreams, codecs & browser cookies",
            }
        )
    else:
        engines.append(
            {
                "name": "yt-dlp Universal Media Extractor",
                "available": False,
                "version": "Not installed",
                "role": "Streaming video/audio extraction",
            }
        )

    engines.append(
        {
            "name": "JavaScript Runtime (YouTube EJS)",
            "available": bool(runtimes),
            "version": "Installed: " + js_label if runtimes else "Missing (install deno)",
            "role": "Solves YouTube JS challenges so cookie-authenticated downloads work",
        }
    )

    for binary, label, role in (
        ("ffmpeg", "FFmpeg Muxer & Transcoder", "Merging 4K/1080p streams, livestreams & MP3/FLAC conversion"),
        ("7z", "7-Zip Archive Extractor", "Auto-extracting .7z, .zip, .iso, and split archives"),
        ("unrar", "UnRAR Extractor", "Auto-extracting .rar archives"),
        ("unzip", "Info-ZIP Extractor", "Fast .zip archive fallback"),
    ):
        path = (
            find_7z()
            if binary == "7z"
            else find_unrar()
            if binary == "unrar"
            else (find_binary(binary) or _safe_which(binary))
        )
        version = "Missing"
        if path:
            version = "Installed"
            if binary == "ffmpeg":
                try:
                    sub_kw: dict[str, Any] = {}
                    if os.name == "nt" or sys.platform == "win32":
                        sub_kw["creationflags"] = _CREATE_NO_WINDOW
                    out = subprocess.check_output(
                        [path, "-version"],
                        stdin=subprocess.DEVNULL,
                        text=True,
                        stderr=subprocess.STDOUT,
                        timeout=2,
                        **sub_kw,
                    )
                    first_line = out.splitlines()[0] if out else ""
                    if first_line:
                        version = first_line.replace("ffmpeg version ", "").split(" ")[0]
                except Exception:
                    pass
        engines.append(
            {
                "name": label,
                "available": bool(path),
                "version": version,
                "role": role,
            }
        )
    return engines
