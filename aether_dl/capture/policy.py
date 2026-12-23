# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Capture browser discovery, pre-intercept URL classification, ad-popup filtering & route policies."""

from __future__ import annotations

import ipaddress
import json
import locale
import math
import os
import platform
import re
import shutil
import sys
import threading
import time
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import parse_qsl, quote, unquote, urlparse

from ..debrid import DEBRID_CDN_DOMAINS, is_debrid_only_host
from ..fs_io import _resolve_facade_attr
from ..host_resolvers import is_file_host
from ..link_analyzer import is_ad_shortener_host
from ..models import DownloadItem, _sanitize_route_label
from ..net_utils import (
    USER_AGENT,
    _MULTI_LABEL_TLDS,
    callable_accepts_kwarg,
    filename_from_url,
    infer_category,
    is_internal_url,
    parse_content_disposition,
    probe_http,
    sanitize_filename,
)
from ..quotas import host_key_from_url

try:
    import gi

    gi.require_version("Gtk", "4.0")
    gi.require_version("Gdk", "4.0")
    gi.require_version("WebKit", "6.0")
    from gi.repository import Gio, GLib, Gtk, WebKit

    _HAS_WEBKIT_GTK = True
except Exception:  # pragma: no cover - Windows or headless fallback when GTK/WebKitGTK are absent
    Gio = None  # type: ignore[assignment]
    GLib = None  # type: ignore[assignment]
    Gtk = None  # type: ignore[assignment]
    WebKit = None  # type: ignore[assignment]
    _HAS_WEBKIT_GTK = False

_ORIG_HAS_WEBKIT_GTK_FLAG = _HAS_WEBKIT_GTK
_ORIG_GTK = Gtk
_ORIG_WEBKIT = WebKit
_ORIG_PROBE_HTTP = probe_http


def _wc_attr(attr_name: str, local_val: Any, orig_val: Any, source_module: Any = None) -> Any:
    return _resolve_facade_attr("aether_dl.web_capture", attr_name, local_val, orig_val, source_module)


def _has_webkit_gtk() -> bool:
    """Return True only when running on non-Windows with live GTK4 + WebKitGTK 6.0 bindings."""
    has_flag = _wc_attr("_HAS_WEBKIT_GTK", _HAS_WEBKIT_GTK, _ORIG_HAS_WEBKIT_GTK_FLAG)
    wk = _wc_attr("WebKit", WebKit, _ORIG_WEBKIT)
    gtk = _wc_attr("Gtk", Gtk, _ORIG_GTK)
    return bool(has_flag and sys.platform != "win32" and wk is not None and gtk is not None)


_ORIG_HAS_WEBKIT_FN = _has_webkit_gtk


def should_handoff_to_http(probe_info: dict[str, Any] | None) -> bool:
    """Decide whether a captured download can safely hand off to the multi-chunk HTTP engine."""
    if not probe_info:
        return False
    if int(probe_info.get("status_code") or 500) >= 400:
        return False
    if probe_info.get("is_html"):
        return False
    return bool(probe_info.get("supports_range") or int(probe_info.get("status_code") or 0) == 206)


def should_keep_browser_stream(
    orig_url: str,
    final_url: str,
    *,
    premium_multi_chunk: bool = False,
) -> bool:
    """Return True when a captured host uses ultra-strict single-use tokens that could break if probed while streaming."""
    from ..downloader import DEBRID_CDN_HINTS, SINGLE_CONNECTION_HOSTS, _host_matches_token

    if premium_multi_chunk:
        return False
    low_final = (final_url or "").lower()
    if any(hint in low_final for hint in DEBRID_CDN_HINTS):
        return False
    for u in (orig_url, final_url):
        host = (urlparse(u or "").hostname or "").lower()
        if host and any(_host_matches_token(host, tok) for tok in SINGLE_CONNECTION_HOSTS):
            return True
    return False


_PREINTERCEPT_NON_DL_PREFIXES = (
    "/captcha",
    "/download/captcha",
    "/download/index",
    "/download/wait",
    "/download/free",
    "/download/started",
    "/download/start",
    "/download/premium",
    "/download/slow",
    "/download/fast",
    "/download/regular",
    "/download/prepare",
    "/download/limit",
    "/download/error",
    "/download/check",
    "/download/confirm",
    "/verify",
    "/login",
    "/auth",
    "/register",
    "/premium",
    "/cdn-cgi/",
)
_PREINTERCEPT_NON_DL_SEGMENTS: frozenset[str] = frozenset({
    "captcha",
    "index",
    "wait",
    "free",
    "started",
    "start",
    "premium",
    "slow",
    "fast",
    "regular",
    "prepare",
    "limit",
    "error",
    "check",
    "confirm",
    "app",
    "apps",
    "client",
    "desktop",
    "mobile",
    "help",
    "faq",
    "guide",
    "terms",
    "privacy",
    "login",
    "register",
})
_PREINTERCEPT_HTML_EXTS = (".html", ".htm", ".php", ".asp", ".aspx", ".jsp")
_PREINTERCEPT_BIN_EXTS = (
    ".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".xz", ".txz", ".bz2", ".zst", ".lz4",
    ".iso", ".img", ".dmg", ".exe", ".msi", ".deb", ".rpm", ".apk", ".appimage", ".flatpak",
    ".bin", ".run", ".jar", ".whl", ".pkg",
    ".mp4", ".mkv", ".webm", ".avi", ".mov", ".m4v", ".flv", ".wmv", ".ts",
    ".mp3", ".flac", ".wav", ".m4a", ".ogg", ".opus", ".aac",
    ".pdf", ".epub", ".cbz", ".cbr",
)
_PREINTERCEPT_HTML_SUBDOMAINS = (
    "www.",
    "app.",
    "my.",
    "get.",
    "m.",
    "eu.",
    "us.",
    "account.",
    "auth.",
    "login.",
)
_PREINTERCEPT_SERVER_SUBDOMAIN_RE = re.compile(
    r"^(?:(?:pr|dl|fs|cdn|store|storage|download|files|get|srv|server|node|edge|sv|st|hd|up|ww|box|vol|disk|data|direct|free|fast|ddl|fq|de|nl|fr|uk|sg|jp|eu|us)\d+|[a-z]{1,2}\d+|[a-z]-\d*|(?:pr|dl|fs|cdn|store|storage|download|files|srv|server|node|edge))[.-]"
)
_PREINTERCEPT_SAME_HOST_DL_RE = re.compile(r"^/download/([a-z0-9_-]{4,})/?$")
_PREINTERCEPT_TRAILING_DL_RE = re.compile(r"^/[a-z0-9_-]{4,}/download/?$")
_PREINTERCEPT_XFS_STORAGE_RE = re.compile(r"^/d/[a-z0-9_-]{12,}/([^/]+)$")
_PREINTERCEPT_XFS_NON_FILE_TAILS: frozenset[str] = frozenset({"view", "edit", "preview", "share", "info", "embed", "watch"})
_PREINTERCEPT_TOKEN_QUERY_KEYS = ("key", "token", "hash", "sig", "expires", "download", "attachment", "file")
_PREINTERCEPT_CDN_HOSTS = (
    "drive.usercontent.google.com",
    "objects.githubusercontent.com",
    *DEBRID_CDN_DOMAINS,
    "r2.dev",
    "r2.cloudflarestorage.com",
    "backblazeb2.com",
    "s3.amazonaws.com",
    "b-cdn.net",
    "fikper-cdn.net",
    "fikper-cdn.com",
)

_SECOND_LEVEL_TLDS = _MULTI_LABEL_TLDS
_ALLOWED_AUTH_CHALLENGE_SUFFIXES = (
    "cloudflare.com",
    "challenges.cloudflare.com",
    "hcaptcha.com",
    "recaptcha.net",
    "ddos-guard.net",
    "geetest.com",
    "arkoselabs.com",
    "friendlycaptcha.com",
    "google.com",
    "gstatic.com",
    "googleapis.com",
    "googleusercontent.com",
    "microsoftonline.com",
    "live.com",
)

_KNOWN_AD_DOMAIN_SUFFIXES = (
    "popads.net",
    "popcash.net",
    "propellerads.com",
    "exoclick.com",
    "hilltopads.net",
    "monetag.com",
    "acscdn.com",
    "onclickalgo.com",
    "doubleclick.net",
    "googlesyndication.com",
    "adnxs.com",
    "juicyads.com",
    "trafficjunky.com",
)

_PREINTERCEPT_BYPASS_LOCK = threading.Lock()
_PREINTERCEPT_BYPASS: dict[str, float] = {}
_PREINTERCEPT_BYPASS_TTL = 300.0


MAX_CAPTURE_COOLDOWN_SECONDS: int = 30 * 86400


def is_blocked_internal_capture_target(url: str, *ref_urls: str) -> bool:
    """Return True if a capture-derived download URL targets an internal/loopback/link-local host
    from a non-internal (or absent) capture origin (blocks page-triggered SSRF into local/LAN/metadata)."""
    clean = (url or "").strip()
    if not clean or not is_internal_url(clean):
        return False
    # Allow only when the user explicitly opened an internal capture origin (e.g. local dev/LAN server).
    for ref in ref_urls:
        ref_clean = (ref or "").strip()
        if ref_clean and is_internal_url(ref_clean):
            return False
    return True


def _safe_int(val: Any, default: int = 0) -> int | None:
    if val is None or isinstance(val, bool):
        return default
    if isinstance(val, float) and not math.isfinite(val):
        return None
    try:
        return int(val)
    except (TypeError, ValueError, OverflowError):
        return None


def sanitize_flow_probe_result(
    raw_json: str,
    *,
    trusted_url: str = "",
    orig_url: str = "",
    viewport: tuple[int, int] = (1040, 760),
) -> dict[str, Any] | None:
    """Parse and defensively validate/clamp flow-assistant probe JSON from a browser page."""
    try:
        data = json.loads(raw_json) if raw_json else {}
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    state = str(data.get("state") or "")
    reason = str(data.get("reason") or "")[:160]
    step = str(data.get("step") or "")[:160]
    raw_url = str(data.get("url") or "").strip()
    eff_trusted = (trusted_url or orig_url or "").strip()
    try:
        r_parsed = urlparse(raw_url)
        r_scheme = (r_parsed.scheme or "").lower()
        r_host = (r_parsed.hostname or "").lower()
    except ValueError:
        r_scheme = ""
        r_host = ""
    valid_raw_url = bool(raw_url and r_scheme in ("http", "https") and r_host)
    if eff_trusted:
        try:
            t_host = (urlparse(eff_trusted).hostname or "").lower()
        except ValueError:
            t_host = ""
        if not valid_raw_url or (
            t_host and not _same_host_family(_registrable_domain(r_host), _registrable_domain(t_host))
        ):
            page_url = eff_trusted
        else:
            page_url = raw_url
    else:
        page_url = raw_url if valid_raw_url else ""

    out: dict[str, Any] = {
        "state": state,
        "reason": reason,
        "step": step,
        "url": page_url,
        "message": str(data.get("message") or "")[:220],
        "host_key": "",
        "seconds": 0,
        "wait_seconds": 1800,
        "x": 0,
        "y": 0,
        "coords_valid": False,
    }

    if state == "cdp_click":
        raw_x = _safe_int(data.get("x"), -1)
        raw_y = _safe_int(data.get("y"), -1)
        vw = max(1, int(viewport[0] or 1040))
        vh = max(1, int(viewport[1] or 760))
        if raw_x is not None and raw_y is not None and 0 <= raw_x < vw and 0 <= raw_y < vh:
            out["x"] = raw_x
            out["y"] = raw_y
            out["coords_valid"] = True
    elif state == "human_gate":
        sec = _safe_int(data.get("seconds"), 0)
        out["seconds"] = max(0, min(600, sec if sec is not None else 0))
    elif state == "countdown":
        sec = _safe_int(data.get("seconds"), 0)
        out["seconds"] = max(0, min(3600, sec if sec is not None else 0))
    elif state == "cooldown":
        wait_s = _safe_int(data.get("wait_seconds"), 1800)
        out["wait_seconds"] = max(1, min(MAX_CAPTURE_COOLDOWN_SECONDS, wait_s if wait_s is not None else 1800))
        trusted_hk = (host_key_from_url(orig_url) or host_key_from_url(eff_trusted) or "").strip().lower()
        raw_hk = str(data.get("host_key") or "").strip().lower()
        out["host_key"] = trusted_hk or (raw_hk if re.fullmatch(r"[a-z0-9._-]{2,64}", raw_hk) else "")

    return out


def _registrable_domain(hostname: str) -> str:
    host = (hostname or "").strip().lower().rstrip(".")
    if not host:
        return ""
    try:
        ipaddress.ip_address(host.strip("[]"))
        return host
    except ValueError:
        pass
    parts = [p for p in host.split(".") if p]
    if len(parts) <= 2:
        return host
    tail2 = ".".join(parts[-2:])
    if tail2 in _SECOND_LEVEL_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return tail2


def _preintercept_bypass_key(url: str, *, exact: bool = False) -> str:
    p = urlparse(url or "")
    host = (p.hostname or "").lower()
    if not host:
        return ""
    if exact:
        return f"url::{(p.scheme or 'https').lower()}://{host}{p.path or '/'}"
    return _registrable_domain(host)


def mark_preintercept_bypass(url: str, *, exact: bool = False) -> None:
    """Temporarily bypass Chromium Fetch pre-intercept for a host (or exact URL path when `exact=True`)."""
    key = _preintercept_bypass_key(url, exact=exact)
    if not key:
        return
    with _PREINTERCEPT_BYPASS_LOCK:
        _PREINTERCEPT_BYPASS[key] = time.monotonic() + _PREINTERCEPT_BYPASS_TTL


def is_preintercept_bypassed(url: str) -> bool:
    """Return True if pre-intercept is temporarily bypassed for url's exact path or registrable domain."""
    dom_key = _preintercept_bypass_key(url, exact=False)
    url_key = _preintercept_bypass_key(url, exact=True)
    if not dom_key and not url_key:
        return False
    now = time.monotonic()
    with _PREINTERCEPT_BYPASS_LOCK:
        for key in (url_key, dom_key):
            if not key:
                continue
            exp = _PREINTERCEPT_BYPASS.get(key)
            if exp is None:
                continue
            if now >= exp:
                _PREINTERCEPT_BYPASS.pop(key, None)
            else:
                return True
        return False


def is_known_ad_url(url: str) -> bool:
    """Return True when url points to a known popunder / ad-redirect host."""
    host = (urlparse(url or "").hostname or "").lower()
    if not host:
        return False
    if is_debrid_only_host(url) or is_file_host(url):
        return False
    if any(host == dom or host.endswith(f".{dom}") for dom in _KNOWN_AD_DOMAIN_SUFFIXES):
        return True
    if re.search(
        r"(?:^|\.)(?=[a-z0-9]*[a-z])(?=[a-z0-9]*\d)(?:(?=[a-z0-9]{12,}\.)|(?=(?:[a-z0-9]*\d){2}))[a-z0-9]{8,}\.(?:shop|click|top|buzz)$",
        host,
    ):
        return True
    if re.search(r"(?:^|[.-])(?:popunder|pop-?ads?|adserver|adtrack|adclick|clicktrack)(?:[.-]|$)", host):
        return True
    return False


def is_preintercept_download_url(
    url: str,
    orig_url: str,
    *,
    current_url: str = "",
    is_redirect: bool = False,
    method: str = "GET",
    redirect_from_method: str = "",
    redirect_from_url: str = "",
) -> bool:
    """Return True if a browser-level Document GET request is unmistakably the final file download URL."""
    if (method or "GET").upper() != "GET":
        return False
    clean = (url or "").strip()
    if not clean or not clean.lower().startswith(("http://", "https://")):
        return False
    if is_known_ad_url(clean) or is_blocked_internal_capture_target(clean, orig_url):
        return False
    parsed = urlparse(clean)
    host = (parsed.hostname or "").lower()
    if not host:
        return False
    if any(host == dom or host.endswith(f".{dom}") for dom in _ALLOWED_AUTH_CHALLENGE_SUFFIXES):
        if host != "drive.usercontent.google.com":
            return False

    path_low = (parsed.path or "/").lower()
    if "/cdn-cgi/" in path_low or any(path_low.startswith(p) for p in _PREINTERCEPT_NON_DL_PREFIXES):
        return False
    if path_low.endswith(_PREINTERCEPT_HTML_EXTS):
        return False

    query_items = [(k.lower(), v.lower()) for k, v in parse_qsl(parsed.query or "", keep_blank_values=True)]
    if any(
        k in ("client_id", "redirect_uri", "response_type", "oauth_token", "samlrequest", "code_challenge")
        for k, _ in query_items
    ):
        return False
    if any(seg in path_low for seg in ("/oauth", "/sso/", "/authorize", "/callback", "/signin", "/sign-in")):
        return False
    has_attachment_query = any(
        k in ("response-content-disposition", "content-disposition", "disposition") and "attachment" in v
        for k, v in query_items
    )
    has_bare_download_flag = any(
        k in ("download", "dl", "attachment") and v in ("", "1", "true", "yes")
        for k, v in query_items
    )
    has_token_query = (
        any(k in _PREINTERCEPT_TOKEN_QUERY_KEYS and bool(v) for k, v in query_items)
        or has_attachment_query
        or has_bare_download_flag
    )

    orig_parsed = urlparse(orig_url or "")
    orig_host = (orig_parsed.hostname or "").lower()
    orig_path = (orig_parsed.path or "/").lower()
    if orig_host and host == orig_host and path_low == orig_path and (parsed.query or "") == (orig_parsed.query or ""):
        return False

    is_cdn_host = any(host == dom or host.endswith(f".{dom}") for dom in _PREINTERCEPT_CDN_HOSTS)
    if host == "drive.usercontent.google.com":
        has_gdrive_confirm = any(k in ("confirm", "uuid") and bool(v) for k, v in query_items)
        if not has_gdrive_confirm:
            is_cdn_host = False
    is_server_sub = (not host.startswith(_PREINTERCEPT_HTML_SUBDOMAINS)) and bool(
        _PREINTERCEPT_SERVER_SUBDOMAIN_RE.match(host)
    )
    if path_low.startswith("/file/") and not (
        is_cdn_host or is_server_sub or has_attachment_query or has_bare_download_flag
    ):
        return False

    cur_parsed = urlparse(current_url or "")
    cur_host = (cur_parsed.hostname or "").lower()
    if is_blocked_internal_capture_target(clean, orig_url):
        return False
    reg_target = _registrable_domain(host)
    same_site = any(
        ref_host and reg_target == _registrable_domain(ref_host)
        for ref_host in (orig_host, cur_host)
    )
    same_family = same_site or any(
        ref_host and _same_host_family(reg_target, _registrable_domain(ref_host))
        for ref_host in (orig_host, cur_host)
    )

    if is_cdn_host or has_attachment_query:
        return True
    non_file_api_tail = path_low.endswith(("/info", "/thumbnail", "/preview", "/status", "/check"))
    if same_site and host != orig_host and is_server_sub and path_low != "/" and not non_file_api_tail:
        return True
    if (not orig_host or host != orig_host) and is_server_sub and not non_file_api_tail and (
        "/dl/" in path_low
        or "/download" in path_low
        or "/d/" in path_low
        or "/get/" in path_low
        or "/cgi-bin/dl.cgi" in path_low
        or (has_token_query and same_family)
    ):
        return True

    if "/cgi-bin/dl.cgi/" in path_low or path_low.endswith("/cgi-bin/dl.cgi"):
        return True
    m_xfs = _PREINTERCEPT_XFS_STORAGE_RE.match(path_low)
    if m_xfs and not non_file_api_tail:
        xfs_tail = m_xfs.group(1).strip().lower()
        if xfs_tail and xfs_tail not in _PREINTERCEPT_XFS_NON_FILE_TAILS and (
            is_server_sub or same_site or "." in xfs_tail
        ):
            return True
    if path_low.startswith(("/api/file/", "/api/files/")) and not non_file_api_tail:
        return True
    if same_site and orig_host:
        m_dl = _PREINTERCEPT_SAME_HOST_DL_RE.match(path_low)
        if m_dl and m_dl.group(1) not in _PREINTERCEPT_NON_DL_SEGMENTS:
            return True
        if _PREINTERCEPT_TRAILING_DL_RE.match(path_low):
            return True

    is_split_ext = bool(re.search(r"\.(?:\d{3}|r\d{2})$", path_low))
    if path_low.endswith(_PREINTERCEPT_BIN_EXTS) or is_split_ext:
        if (
            (orig_host and host != orig_host)
            or is_redirect
            or "/download" in path_low
            or "/dl/" in path_low
            or "/d/" in path_low
            or "/get/" in path_low
            or "/cgi-bin/dl.cgi" in path_low
            or has_token_query
        ):
            return True

    if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", host) and (
        "/d/" in path_low or "/dl/" in path_low or "/files/" in path_low or "/download" in path_low or "/cgi-bin/dl.cgi" in path_low
    ):
        return True

    if is_redirect:
        if same_site and cur_host and host != cur_host and is_server_sub:
            return True
        if "/download" in path_low or "/dl/" in path_low or "/d/" in path_low or "/cdn" in path_low or "/cgi-bin/dl.cgi" in path_low or has_token_query:
            return True
        if (redirect_from_method or "").upper() == "POST":
            prev_parsed = urlparse(redirect_from_url or "")
            prev_host = (prev_parsed.hostname or "").lower()
            prev_path = (prev_parsed.path or "/").lower()
            if (
                prev_host
                and not host.startswith("www.")
                and path_low != "/"
                and (host != prev_host or (path_low != prev_path and ("/d/" in path_low or "/dl/" in path_low or "/cgi-bin/dl.cgi" in path_low or "/files/" in path_low or has_token_query or path_low.endswith(_PREINTERCEPT_BIN_EXTS) or is_split_ext)))
                and not any(tok in prev_path for tok in ("/captcha", "/login", "/auth", "/verify", "/register"))
                and not path_low.startswith(("/login", "/auth", "/register", "/captcha", "/verify", "/account", "/user"))
            ):
                return True

    return False


def is_allowed_subframe_download(url: str, base_url: str, orig_url: str = "") -> bool:
    """Allow a non-main-frame download iff not an ad/internal SSRF target AND matches host family, known CDN, or file host."""
    clean = (url or "").strip()
    if not clean or not clean.lower().startswith(("http://", "https://")):
        return False
    if is_known_ad_url(clean) or is_blocked_internal_capture_target(clean, orig_url):
        return False
    try:
        host = (urlparse(clean).hostname or "").lower()
    except ValueError:
        return False
    if not host:
        return False
    if any(host == dom or host.endswith(f".{dom}") for dom in _PREINTERCEPT_CDN_HOSTS):
        return True
    if is_file_host(clean):
        return True
    reg_target = _registrable_domain(host)
    for ref in (orig_url, base_url):
        ref_clean = (ref or "").strip()
        if not ref_clean:
            continue
        try:
            ref_host = (urlparse(ref_clean).hostname or "").lower()
        except ValueError:
            ref_host = ""
        if ref_host and reg_target and _same_host_family(reg_target, _registrable_domain(ref_host)):
            return True
    return False


def is_safe_subframe_preintercept_url(url: str, primary_url: str, orig_url: str = "") -> bool:
    """Return True when a Request-stage subframe/new-tab pre-intercept URL is a safe host/CDN download (never an ad or unrelated 3rd-party iframe)."""
    return is_allowed_subframe_download(url, primary_url, orig_url)


def format_accept_language(raw: str) -> str:
    """Format a browser `navigator.languages` / system locale string into a Chrome-style `Accept-Language` header."""
    clean = str(raw or "").strip()
    if not clean:
        return ""
    if ";q=" in clean.lower():
        return clean
    parts: list[str] = []
    seen: set[str] = set()
    for tok in clean.split(","):
        t = tok.strip().split(".", 1)[0].split("@", 1)[0].replace("_", "-")
        if not t or t.upper() in ("C", "POSIX"):
            continue
        if not re.match(r"^[A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,8})*$", t):
            continue
        low = t.lower()
        if low not in seen:
            seen.add(low)
            parts.append(t)
        if "-" in t:
            base = t.split("-", 1)[0]
            if base.lower() not in seen:
                seen.add(base.lower())
                parts.append(base)
        if len(parts) >= 4:
            break
    if not parts:
        return ""
    out = [parts[0]]
    for idx, tag in enumerate(parts[1:], start=1):
        q = max(1, 10 - idx)
        out.append(f"{tag};q=0.{q}")
    return ",".join(out)


def default_accept_language() -> str:
    """Derive a realistic default `Accept-Language` header from the OS locale (fallback `en-US,en;q=0.9`)."""
    candidates: list[str] = []
    if sys.platform == "win32":
        try:
            import ctypes

            buf = ctypes.create_unicode_buffer(85)
            n = ctypes.windll.kernel32.GetUserDefaultLocaleName(buf, len(buf))
            if n > 0 and buf.value:
                candidates.append(str(buf.value))
        except Exception:
            pass
    try:
        loc_code = locale.getlocale()[0]
        if loc_code:
            candidates.append(str(loc_code))
    except Exception:
        pass
    for env_k in ("LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"):
        val = (os.environ.get(env_k) or "").strip()
        if val:
            candidates.append(val.replace(":", ","))
    for cand in candidates:
        formatted = format_accept_language(cand)
        if formatted:
            return formatted
    return "en-US,en;q=0.9"


def build_cdp_fetch_enable_params(*, handle_auth: bool = False) -> dict[str, Any]:
    """Build CDP `Fetch.enable` parameters for Document + Other Request/Response interception."""
    params: dict[str, Any] = {
        "patterns": [
            {"urlPattern": "*", "resourceType": "Document", "requestStage": "Request"},
            {"urlPattern": "*", "resourceType": "Document", "requestStage": "Response"},
            {"urlPattern": "*", "resourceType": "Other", "requestStage": "Request"},
            {"urlPattern": "*", "resourceType": "Other", "requestStage": "Response"},
        ],
    }
    if handle_auth:
        params["handleAuthRequests"] = True
    return params


def build_headless_ua_override(raw_ua: str) -> tuple[str, dict[str, Any]]:
    """Return `(clean_ua, userAgentMetadata)` stripping HeadlessChrome for CDP `Emulation.setUserAgentOverride`."""
    clean_ua = re.sub(r"HeadlessChrome/", "Chrome/", raw_ua or USER_AGENT)
    m_ver = re.search(r"Chrome/(\d+)\.(\d+\.\d+\.\d+)", clean_ua)
    maj_v = m_ver.group(1) if m_ver else "131"
    full_v = f"{maj_v}.{m_ver.group(2)}" if m_ver else "131.0.0.0"
    m_edg = re.search(r"Edg/(\d+)\.(\d+\.\d+\.\d+)", clean_ua)
    m_opr = re.search(r"OPR/(\d+)\.(\d+\.\d+\.\d+)", clean_ua)
    if m_edg:
        primary_brand, b_maj, b_full = "Microsoft Edge", m_edg.group(1), f"{m_edg.group(1)}.{m_edg.group(2)}"
    elif m_opr:
        primary_brand, b_maj, b_full = "Opera", m_opr.group(1), f"{m_opr.group(1)}.{m_opr.group(2)}"
    elif "Brave" in clean_ua:
        primary_brand, b_maj, b_full = "Brave", maj_v, full_v
    else:
        primary_brand, b_maj, b_full = "Google Chrome", maj_v, full_v
    plat = "Windows" if sys.platform == "win32" else ("macOS" if sys.platform == "darwin" else "Linux")
    arch = "arm64" if platform.machine().lower() in ("arm64", "aarch64") else "x86"
    ua_meta = {
        "brands": [
            {"brand": primary_brand, "version": b_maj},
            {"brand": "Chromium", "version": maj_v},
            {"brand": "Not_A Brand", "version": "24"},
        ],
        "fullVersionList": [
            {"brand": primary_brand, "version": b_full},
            {"brand": "Chromium", "version": full_v},
            {"brand": "Not_A Brand", "version": "24.0.0.0"},
        ],
        "fullVersion": full_v,
        "platform": plat,
        "platformVersion": "6.0.0" if plat == "Linux" else "10.0.0",
        "architecture": arch,
        "model": "",
        "mobile": False,
        "bitness": "64",
    }
    return clean_ua, ua_meta


def build_capture_request_headers(
    req_headers: dict[str, Any],
    *,
    ua: str,
    referer: str,
    cookie_hdr: str,
    fallback_accept_language: str = "",
) -> dict[str, str]:
    """Build sanitized Chromium-coherent headers for native HTTP handoff (preserving Client Hints & Accept-Language)."""
    extra_headers: dict[str, str] = {"User-Agent": re.sub(r"HeadlessChrome/", "Chrome/", ua or USER_AGENT)}
    safe_map = {
        "accept": "Accept",
        "accept-language": "Accept-Language",
        "sec-fetch-site": "Sec-Fetch-Site",
        "sec-ch-ua": "Sec-CH-UA",
        "sec-ch-ua-mobile": "Sec-CH-UA-Mobile",
        "sec-ch-ua-platform": "Sec-CH-UA-Platform",
    }
    eff_referer = referer
    for k, v in req_headers.items():
        kl = str(k).lower()
        sv = str(v or "").strip()
        if not sv:
            continue
        if kl == "referer":
            eff_referer = sv
        elif kl == "user-agent":
            extra_headers["User-Agent"] = re.sub(r"HeadlessChrome/", "Chrome/", sv)
        elif kl in safe_map:
            if kl == "sec-ch-ua":
                sv = sv.replace("HeadlessChrome", "Google Chrome")
            extra_headers[safe_map[kl]] = sv
    if "Accept-Language" not in extra_headers:
        extra_headers["Accept-Language"] = fallback_accept_language or default_accept_language()
    if eff_referer:
        extra_headers["Referer"] = eff_referer
    if cookie_hdr:
        extra_headers["Cookie"] = cookie_hdr
    return extra_headers


def _guess_preintercept_filename(url: str, orig_url: str) -> str:
    """Derive a clean filename for a pre-intercepted URL before Content-Disposition arrives."""
    for cand in (url, orig_url):
        if not cand:
            continue
        p = urlparse(cand)
        for k, v in parse_qsl(p.query or "", keep_blank_values=True):
            if k.lower() in ("response-content-disposition", "content-disposition") and v:
                cd_name = parse_content_disposition(v)
                if cd_name:
                    return sanitize_filename(cd_name, "capture_download")
    for cand in (url, orig_url):
        if not cand:
            continue
        p = urlparse(cand)
        raw_name = PurePosixPath(unquote(p.path or "")).name
        if raw_name:
            low = raw_name.lower()
            if low.endswith(_PREINTERCEPT_HTML_EXTS):
                stripped = raw_name.rsplit(".", 1)[0]
                if any(stripped.lower().endswith(ext) for ext in _PREINTERCEPT_BIN_EXTS):
                    return sanitize_filename(stripped, "capture_download")
            elif "." in raw_name and not low.startswith("."):
                return sanitize_filename(raw_name, "capture_download")
    for cand in (url, orig_url):
        if not cand:
            continue
        fallback = filename_from_url(cand)
        cand_host = (urlparse(cand).hostname or "").lower()
        if (
            fallback
            and fallback != "download"
            and fallback.lower() != cand_host
            and not fallback.lower().endswith(_PREINTERCEPT_HTML_EXTS)
        ):
            return sanitize_filename(fallback, "capture_download")
    return "capture_download"


def should_use_hidden_first(url: str, error_text: str = "") -> bool:
    """Return True when capture should run background-first via Guided Capture Flow Assistant,
    revealing the browser window ONLY when a live CAPTCHA/human gate appears or automation gets stuck."""
    clean = (url or "").strip()
    if not clean or not clean.lower().startswith(("http://", "https://")):
        return False
    if is_ad_shortener_host(clean):
        return False
    low_err = (error_text or "").lower()
    explicit_login_markers = (
        "sign-in",
        "sign in",
        "login required",
        "folder is password-protected",
        "you need access",
    )
    if any(m in low_err for m in explicit_login_markers):
        return False
    return True


CAPTURE_BROWSER_PRIORITY: tuple[str, ...] = (
    "chrome",
    "chromium",
    "brave",
    "vivaldi",
    "edge",
    "opera",
    "webkit",
)
VALID_CAPTURE_BROWSERS: tuple[str, ...] = ("auto", *CAPTURE_BROWSER_PRIORITY)

_CAPTURE_BROWSER_DEFS: tuple[tuple[str, str, str, tuple[str, ...], tuple[str, ...]], ...] = (
    ("chrome", "Google Chrome", "Chrome", ("google-chrome-stable", "google-chrome"), ("com.google.Chrome",)),
    (
        "chromium",
        "Chromium",
        "Chromium",
        ("chromium", "chromium-browser"),
        ("org.chromium.Chromium", "io.github.ungoogled_software.ungoogled_chromium"),
    ),
    ("brave", "Brave Browser", "Brave", ("brave-browser", "brave"), ("com.brave.Browser",)),
    ("vivaldi", "Vivaldi", "Vivaldi", ("vivaldi-stable", "vivaldi"), ("com.vivaldi.Vivaldi",)),
    ("edge", "Microsoft Edge", "Edge", ("microsoft-edge-stable", "microsoft-edge"), ("com.microsoft.Edge",)),
    ("opera", "Opera", "Opera", ("opera",), ("com.opera.Opera",)),
)


def _windows_install_roots() -> tuple[str, ...]:
    pf = (os.environ.get("ProgramFiles") or r"C:\Program Files").strip()
    pf86 = (os.environ.get("ProgramFiles(x86)") or r"C:\Program Files (x86)").strip()
    local_app = (os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")).strip()
    out: list[str] = []
    for r in (pf, pf86, local_app):
        if r and r not in out:
            out.append(r)
    return tuple(out)


def _find_exe_on_windows_path(exe_names: tuple[str, ...], *, exclude_subpath: str = "") -> str | None:
    """Search explicit non-empty, non-`.` absolute PATH entries for `.exe` binaries only (never PATHEXT or CWD)."""
    raw_path = os.environ.get("PATH") or ""
    if not raw_path:
        return None
    norm_names = tuple(
        n if n.lower().endswith(".exe") else f"{n}.exe"
        for n in exe_names
        if n and "/" not in n and "\\" not in n
    )
    if not norm_names:
        return None
    sep = ";" if (";" in raw_path or os.name == "nt") else os.pathsep
    for entry in raw_path.split(sep):
        cleaned = entry.strip().strip('"')
        if not cleaned or cleaned in (".", "./", ".\\"):
            continue
        dir_p = Path(cleaned)
        if not dir_p.is_absolute() and not re.match(r"^[a-zA-Z]:[\\/]", cleaned):
            continue
        for ename in norm_names:
            cand = dir_p / ename
            if cand.is_file():
                low_s = str(cand).lower()
                if exclude_subpath and (f"\\{exclude_subpath}\\" in low_s or f"/{exclude_subpath}/" in low_s):
                    continue
                return str(cand)
    return None


def _find_windows_browser_binary(names: tuple[str, ...]) -> str | None:
    pf = (os.environ.get("ProgramFiles") or r"C:\Program Files").strip()
    pf86 = (os.environ.get("ProgramFiles(x86)") or r"C:\Program Files (x86)").strip()
    local_app = (os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")).strip()
    roots = _windows_install_roots()
    edge_roots = tuple(dict.fromkeys(r for r in (pf86, pf, local_app) if r))
    vivaldi_roots = tuple(dict.fromkeys(r for r in (local_app, pf, pf86) if r))

    low_names = {n.lower() for n in names}

    if "google-chrome" in low_names or "google-chrome-stable" in low_names:
        for r in roots:
            cp = Path(r) / "Google" / "Chrome" / "Application" / "chrome.exe"
            if cp.is_file():
                return str(cp)
        return _find_exe_on_windows_path(("chrome.exe",), exclude_subpath="chromium")

    if "chromium" in low_names or "chromium-browser" in low_names:
        for r in roots:
            cp = Path(r) / "Chromium" / "Application" / "chrome.exe"
            if cp.is_file():
                return str(cp)
        return _find_exe_on_windows_path(("chromium.exe",))

    if "brave" in low_names or "brave-browser" in low_names:
        for r in roots:
            cp = Path(r) / "BraveSoftware" / "Brave-Browser" / "Application" / "brave.exe"
            if cp.is_file():
                return str(cp)
        return _find_exe_on_windows_path(("brave.exe",))

    if "vivaldi" in low_names or "vivaldi-stable" in low_names:
        for r in vivaldi_roots:
            cp = Path(r) / "Vivaldi" / "Application" / "vivaldi.exe"
            if cp.is_file():
                return str(cp)
        return _find_exe_on_windows_path(("vivaldi.exe",))

    if (
        "microsoft-edge" in low_names
        or "microsoft-edge-stable" in low_names
        or "msedge" in low_names
        or "msedge.exe" in low_names
    ):
        for r in edge_roots:
            cp = Path(r) / "Microsoft" / "Edge" / "Application" / "msedge.exe"
            if cp.is_file():
                return str(cp)
        return _find_exe_on_windows_path(("msedge.exe",))

    if "opera" in low_names:
        # Prefer direct `opera.exe` (including versioned `<OperaDir>/<version>/opera.exe`) over `launcher.exe`,
        # because `launcher.exe` spawns a detached child and immediately exits (breaking PID/exit tracking).
        opera_dirs: list[Path] = []
        if local_app:
            opera_dirs.append(Path(local_app) / "Programs" / "Opera")
            opera_dirs.append(Path(local_app) / "Programs" / "Opera GX")
        for r in roots:
            opera_dirs.append(Path(r) / "Opera")
            opera_dirs.append(Path(r) / "Opera GX")
        for odir in opera_dirs:
            direct_exe = odir / "opera.exe"
            if direct_exe.is_file():
                return str(direct_exe)
            if odir.is_dir():
                try:
                    ver_bins = sorted(
                        (p / "opera.exe" for p in odir.iterdir() if p.is_dir() and (p / "opera.exe").is_file()),
                        key=lambda p: tuple(int(seg) if seg.isdigit() else 0 for seg in p.parent.name.split(".")),
                        reverse=True,
                    )
                    if ver_bins:
                        return str(ver_bins[0])
                except OSError:
                    pass
        for odir in opera_dirs:
            launcher_exe = odir / "launcher.exe"
            if launcher_exe.is_file():
                return str(launcher_exe)
        return _find_exe_on_windows_path(("opera.exe",))

    return _find_exe_on_windows_path(tuple(n if n.lower().endswith(".exe") else f"{n}.exe" for n in names))


def _find_browser_binary(names: tuple[str, ...]) -> str | None:
    if sys.platform == "win32":
        return _find_windows_browser_binary(names)
    for name in names:
        hit = shutil.which(name)
        if hit and os.access(hit, os.X_OK):
            return hit
    extra_dirs = (
        "/usr/bin",
        "/usr/local/bin",
        "/snap/bin",
        "/opt/google/chrome",
        "/opt/brave.com/brave",
        "/opt/vivaldi",
        "/opt/microsoft/msedge",
    )
    for d in extra_dirs:
        for name in names:
            cand = Path(d) / name
            if cand.is_file() and os.access(cand, os.X_OK):
                return str(cand)
    return None


def _find_flatpak_app(app_ids: tuple[str, ...]) -> str | None:
    if sys.platform == "win32" or not shutil.which("flatpak"):
        return None
    roots = (
        Path("/var/lib/flatpak/app"),
        Path.home() / ".local" / "share" / "flatpak" / "app",
    )
    for app_id in app_ids:
        for root in roots:
            if (root / app_id / "current").exists():
                return app_id
    return None


_ORIG_FIND_BROWSER_BINARY = _find_browser_binary
_ORIG_FIND_FLATPAK_APP = _find_flatpak_app


def detect_capture_browsers(preferred: str = "auto") -> dict[str, Any]:
    """Detect available real Chromium/Edge browsers (Windows/Linux/Flatpak) and built-in WebKitGTK."""
    pref = (preferred or "auto").strip().lower()
    if pref not in VALID_CAPTURE_BROWSERS:
        pref = "auto"

    find_bin_fn = _wc_attr("_find_browser_binary", _find_browser_binary, _ORIG_FIND_BROWSER_BINARY)
    find_fp_fn = _wc_attr("_find_flatpak_app", _find_flatpak_app, _ORIG_FIND_FLATPAK_APP)
    has_wk_fn = _wc_attr("_has_webkit_gtk", _has_webkit_gtk, _ORIG_HAS_WEBKIT_FN)

    specs: list[dict[str, Any]] = []
    for bid, full_name, short_name, bins, fp_ids in _CAPTURE_BROWSER_DEFS:
        bin_path = find_bin_fn(bins)
        fp_id = find_fp_fn(fp_ids) if not bin_path else None
        if bin_path:
            specs.append(
                {
                    "id": bid,
                    "name": full_name,
                    "short_name": short_name,
                    "kind": "native",
                    "available": True,
                    "command": [bin_path],
                    "flatpak_id": "",
                    "note": f"System {short_name} ({bin_path}) • Full Cloudflare Turnstile support",
                }
            )
        elif fp_id:
            specs.append(
                {
                    "id": bid,
                    "name": f"{full_name} (Flatpak)",
                    "short_name": short_name,
                    "kind": "flatpak",
                    "available": True,
                    "command": ["flatpak", "run", fp_id],
                    "flatpak_id": fp_id,
                    "note": f"Flatpak {short_name} ({fp_id}) • Full Cloudflare Turnstile support",
                }
            )
        else:
            specs.append(
                {
                    "id": bid,
                    "name": full_name,
                    "short_name": short_name,
                    "kind": "none",
                    "available": False,
                    "command": [],
                    "flatpak_id": "",
                    "note": f"{full_name} not installed on this system",
                }
            )

    webkit_avail = has_wk_fn()
    if sys.platform != "win32":
        specs.append(
            {
                "id": "webkit",
                "name": "Built-in WebKitGTK 6.0",
                "short_name": "WebKitGTK",
                "kind": "builtin" if webkit_avail else "none",
                "available": webkit_avail,
                "command": [],
                "flatpak_id": "",
                "note": "In-app WebKitGTK window (may fail strict Cloudflare Turnstile checks)",
            }
        )

    fallback_best = "webkit" if webkit_avail else ""
    best_browser = next((s["id"] for s in specs if s["available"]), fallback_best)
    avail_ids = {s["id"] for s in specs if s["available"]}
    active_browser = pref if (pref != "auto" and pref in avail_ids) else best_browser

    for s in specs:
        s["recommended"] = bool(best_browser and s["id"] == best_browser)
        s["active"] = bool(active_browser and s["id"] == active_browser)

    return {
        "browsers": specs,
        "best_browser": best_browser,
        "active_browser": active_browser,
        "preferred": pref,
    }


def _cookie_header_for_url(cookies: list[dict[str, Any]], url: str) -> str:
    """Build an RFC 6265-matching Cookie request header for url from exported browser cookies."""
    parsed = urlparse(url or "")
    req_host = (parsed.hostname or "").lower()
    req_path = parsed.path or "/"
    is_https = (parsed.scheme or "").lower() == "https"
    now = time.time()
    matched: list[tuple[int, int, str, str]] = []
    for c in cookies:
        name = str(c.get("name") or "")
        if not name:
            continue
        raw_dom = str(c.get("domain") or "").lower()
        domain = raw_dom.lstrip(".")
        if not domain:
            continue
        is_sub = raw_dom.startswith(".") or bool(c.get("domain_initial_dot"))
        if is_sub:
            if req_host != domain and not req_host.endswith(f".{domain}"):
                continue
        else:
            if req_host != domain:
                continue
        cpath = str(c.get("path") or "/") or "/"
        if cpath != "/" and not (
            req_path == cpath
            or (cpath.endswith("/") and req_path.startswith(cpath))
            or req_path.startswith(cpath + "/")
        ):
            continue
        if bool(c.get("secure")) and not is_https:
            continue
        exp = float(c.get("expires") or 0)
        if exp > 0 and exp < now:
            continue
        matched.append((len(cpath), len(domain), name, str(c.get("value") or "")))
    matched.sort(key=lambda item: (-item[0], -item[1]))
    pairs: list[str] = []
    seen_names: set[str] = set()
    for _plen, _dlen, name, val in matched:
        if name in seen_names:
            continue
        seen_names.add(name)
        pairs.append(f"{name}={val}")
    return "; ".join(pairs)


def _friendly_package_name(orig_url: str, final_url: str, host_key: str) -> str:
    if host_key:
        return host_key.capitalize()
    for candidate in (orig_url, final_url):
        host = (urlparse(candidate or "").hostname or "").lower()
        if host:
            reg = _registrable_domain(host)
            label = reg.split(".", 1)[0]
            if label:
                return label.capitalize()
    return "Browser Capture"


class ChromiumProxyBusyError(RuntimeError):
    """Raised when Chromium has an active download stream on a different proxy route."""


def _format_host_port(host: str, port: int) -> str:
    clean_host = (host or "").strip()
    if ":" in clean_host and not clean_host.startswith("["):
        clean_host = f"[{clean_host}]"
    return f"{clean_host}:{port}" if port > 0 else clean_host


def _extract_route_meta(route_spec: Any) -> dict[str, Any]:
    """Extract normalized, credential-safe metadata and raw proxy info from an optional RouteSpec."""
    if route_spec is None or bool(getattr(route_spec, "is_direct", True)):
        return {
            "is_proxied": False,
            "route_id": "direct",
            "route_label": "",
            "proxy_url": "",
            "scheme": "",
            "host": "",
            "port": 0,
            "username": "",
            "password": "",
        }
    raw_proxy_url = str(getattr(route_spec, "proxy_url", "") or "").strip()
    if not raw_proxy_url:
        return {
            "is_proxied": False,
            "route_id": "direct",
            "route_label": "",
            "proxy_url": "",
            "scheme": "",
            "host": "",
            "port": 0,
            "username": "",
            "password": "",
        }
    parsed = urlparse(raw_proxy_url)
    scheme = (parsed.scheme or str(getattr(route_spec, "scheme", "") or "http")).lower()
    host = parsed.hostname or str(getattr(route_spec, "host", "") or "").strip()
    port = int(parsed.port or getattr(route_spec, "port", 0) or 0)
    username = (
        unquote(parsed.username)
        if parsed.username is not None
        else str(getattr(route_spec, "username", "") or "")
    )
    password = (
        unquote(parsed.password)
        if parsed.password is not None
        else str(getattr(route_spec, "password", "") or "")
    )
    route_id = str(getattr(route_spec, "route_id", "") or "direct").strip() or "direct"
    raw_label = str(getattr(route_spec, "label", "") or "")
    return {
        "is_proxied": bool(host and port > 0),
        "route_id": route_id,
        "route_label": _sanitize_route_label(raw_label),
        "proxy_url": raw_proxy_url,
        "scheme": scheme,
        "host": host,
        "port": port,
        "username": username,
        "password": password,
    }


def _webkit_proxy_uri_from_route(route_spec: Any) -> str:
    """Build a GIO/WebKitGTK 6.0 compatible proxy URI (normalizing socks5h/socks -> socks5)."""
    meta = _extract_route_meta(route_spec)
    if not meta["is_proxied"]:
        return ""
    scheme = meta["scheme"]
    if scheme in ("socks5h", "socks"):
        scheme = "socks5"
    elif scheme not in ("http", "https", "socks5", "socks4", "socks4a"):
        scheme = "http"
    hp = _format_host_port(meta["host"], meta["port"])
    user = meta["username"]
    pw = meta["password"]
    if user or pw:
        auth = f"{quote(user, safe='')}:{quote(pw, safe='')}@"
    else:
        auth = ""
    return f"{scheme}://{auth}{hp}"


def _resolve_chromium_proxy_endpoint(
    route_spec: Any,
    *,
    proxy_manager: Any = None,
    chromium_proxy_endpoint: tuple[str, str, str] | None = None,
) -> tuple[str, str, str]:
    """Return `(proxy_server_arg, auth_user, auth_pass)` for Chromium CLI + CDP Fetch auth."""
    if chromium_proxy_endpoint is not None:
        srv, u, p = chromium_proxy_endpoint
        return (str(srv or "").strip(), str(u or ""), str(p or ""))
    meta = _extract_route_meta(route_spec)
    if not meta["is_proxied"]:
        return ("", "", "")
    if proxy_manager is not None and hasattr(proxy_manager, "ensure_chromium_proxy_endpoint"):
        ep = proxy_manager.ensure_chromium_proxy_endpoint(route_spec)
        if isinstance(ep, tuple) and len(ep) == 3:
            return (str(ep[0] or "").strip(), str(ep[1] or ""), str(ep[2] or ""))
    scheme = meta["scheme"]
    user = meta["username"]
    pw = meta["password"]
    if scheme in ("socks5", "socks5h", "socks") and (user or pw):
        try:
            from .. import proxy_manager as _pm_mod  # type: ignore[attr-defined]

            if hasattr(_pm_mod, "ensure_chromium_proxy_endpoint"):
                ep = _pm_mod.ensure_chromium_proxy_endpoint(route_spec)
                if isinstance(ep, tuple) and len(ep) == 3:
                    return (str(ep[0] or "").strip(), str(ep[1] or ""), str(ep[2] or ""))
        except Exception as exc:
            raise RuntimeError(f"Failed starting local HTTP CONNECT relay for Chromium SOCKS5 route: {exc}") from exc
        raise RuntimeError("Chromium authenticated SOCKS5 proxy route requires local HTTP CONNECT relay")
    cli_scheme = "socks5" if scheme in ("socks5", "socks5h", "socks") else (scheme if scheme in ("http", "https") else "http")
    hp = _format_host_port(meta["host"], meta["port"])
    return (f"{cli_scheme}://{hp}", user, pw)


def classify_cdp_response_download(
    url: str,
    status_code: int,
    response_headers: Any,
    *,
    method: str = "GET",
    orig_url: str = "",
) -> dict[str, Any]:
    """Inspect CDP `Fetch.requestPaused` Response-stage headers to detect real file downloads host-agnostically."""
    out: dict[str, Any] = {
        "is_download": False,
        "filename": "",
        "content_length": 0,
        "supports_range": False,
    }
    if (method or "GET").upper() != "GET":
        return out
    if int(status_code or 0) not in (200, 206):
        return out
    clean = (url or "").strip()
    if (
        not clean
        or not clean.lower().startswith(("http://", "https://"))
        or is_known_ad_url(clean)
        or is_blocked_internal_capture_target(clean, orig_url)
    ):
        return out

    hdrs: dict[str, str] = {}
    if isinstance(response_headers, dict):
        for k, v in response_headers.items():
            kl = str(k or "").strip().lower()
            if kl:
                hdrs[kl] = str(v or "").strip()
    elif isinstance(response_headers, (list, tuple)):
        for entry in response_headers:
            if not isinstance(entry, dict):
                continue
            kl = str(entry.get("name") or "").strip().lower()
            if kl:
                hdrs[kl] = str(entry.get("value") or "").strip()

    raw_cdisp = hdrs.get("content-disposition", "")
    cdisp_low = raw_cdisp.lower()
    cd_name = parse_content_disposition(raw_cdisp) if raw_cdisp else ""
    raw_ctype = hdrs.get("content-type", "")
    ctype = raw_ctype.split(";", 1)[0].strip().lower()
    raw_clen = hdrs.get("content-length", "")
    clen = int(raw_clen) if raw_clen.isdigit() else 0
    if clen == 0 and int(status_code) == 206:
        cr = hdrs.get("content-range", "")
        if "/" in cr:
            tot = cr.rsplit("/", 1)[-1].strip()
            if tot.isdigit():
                clen = int(tot)
    ar_low = hdrs.get("accept-ranges", "").lower()
    supports_range = ("bytes" in ar_low) or (int(status_code) == 206)

    non_download_mimes = {
        "",
        "text/html",
        "application/xhtml+xml",
        "text/plain",
        "text/css",
        "text/javascript",
        "application/javascript",
        "application/x-javascript",
        "application/json",
        "application/xml",
        "text/xml",
        "image/svg+xml",
        "application/wasm",
        "application/x-protobuf",
        "application/ocsp-response",
    }
    is_non_dl_mime = (
        ctype in non_download_mimes
        or ctype.endswith(("+json", "+xml"))
        or ctype.startswith(("application/font-", "application/x-font-", "font/"))
    )
    is_attachment = "attachment" in cdisp_low
    is_html = ctype in ("text/html", "application/xhtml+xml")
    is_binary_mime = (
        ctype.startswith(("application/", "video/", "audio/", "binary/"))
        and not is_non_dl_mime
        and ctype != "application/pdf"
    )
    is_dl = bool(
        (is_attachment and not is_html)
        or (cd_name and not is_non_dl_mime and ctype != "application/pdf")
        or (is_binary_mime and (clen == 0 or clen >= 16384))
    )
    out["is_download"] = is_dl
    out["filename"] = sanitize_filename(cd_name, "") if cd_name else ""
    out["content_length"] = clen
    out["supports_range"] = supports_range
    return out


def _cookie_jar_from_exported(exported_cookies: list[dict[str, Any]] | None) -> Any:
    """Build an http.cookiejar.CookieJar from exported capture cookies for multi-hop probe redirects."""
    if not exported_cookies:
        return None
    import http.cookiejar

    jar = http.cookiejar.CookieJar(
        policy=http.cookiejar.DefaultCookiePolicy(
            strict_ns_domain=http.cookiejar.DefaultCookiePolicy.DomainStrictNonDomain
        )
    )
    now = time.time()
    for c in exported_cookies:
        name = str(c.get("name") or "")
        raw_dom = str(c.get("domain") or "").strip().lower()
        if not name or not raw_dom:
            continue
        try:
            exp_f = float(c.get("expires") or 0)
            exp = int(exp_f) if exp_f > 0 else None
        except (TypeError, ValueError, OverflowError):
            exp = None
        if exp is not None and exp < now:
            continue
        is_sub = raw_dom.startswith(".")
        ck = http.cookiejar.Cookie(
            version=0,
            name=name,
            value=str(c.get("value") or ""),
            port=None,
            port_specified=False,
            domain=raw_dom,
            domain_specified=is_sub,
            domain_initial_dot=is_sub,
            path=str(c.get("path") or "/") or "/",
            path_specified=True,
            secure=bool(c.get("secure")),
            expires=exp,
            discard=exp is None,
            comment=None,
            comment_url=None,
            rest={},
            rfc2109=False,
        )
        jar.set_cookie(ck)
    return jar


def _probe_with_optional_proxy(
    url: str,
    *,
    extra_headers: dict[str, str] | None = None,
    user_agent: str = USER_AGENT,
    proxy_url: str = "",
    exported_cookies: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Call `probe_http` forwarding `proxy_url`, `cookies`, and `allow_cffi_fallback` when supported."""
    probe_fn = _wc_attr("probe_http", probe_http, _ORIG_PROBE_HTTP, "aether_dl.net_utils")
    clean_proxy = (proxy_url or "").strip()
    kw: dict[str, Any] = {
        "extra_headers": extra_headers,
        "user_agent": user_agent,
    }
    if exported_cookies and callable_accepts_kwarg(probe_fn, "cookies"):
        jar = _cookie_jar_from_exported(exported_cookies)
        if jar is not None:
            kw["cookies"] = jar
    if clean_proxy and callable_accepts_kwarg(probe_fn, "proxy_url"):
        kw["proxy_url"] = clean_proxy
    if callable_accepts_kwarg(probe_fn, "allow_cffi_fallback"):
        kw["allow_cffi_fallback"] = True
    if callable_accepts_kwarg(probe_fn, "prefer_cffi"):
        kw["prefer_cffi"] = True
    return probe_fn(url, **kw)


def _make_capture_download_item(
    cap_state: dict[str, Any],
    *,
    engine: str,
    resolved_url: str,
    filename: str,
    size_bytes: int,
    supports_range: bool,
    extra_headers: dict[str, str],
    quality_label: str,
    auto_extract: bool,
) -> DownloadItem:
    orig_url = cap_state["orig_url"] or resolved_url
    hkey = host_key_from_url(orig_url) or host_key_from_url(resolved_url)
    dl_kwargs: dict[str, Any] = {
        "url": orig_url,
        "resolved_url": resolved_url,
        "filename": filename,
        "package_name": _friendly_package_name(orig_url, resolved_url, hkey),
        "save_dir": str(cap_state["save_dir"]),
        "engine": engine,
        "format_id": "best",
        "quality_label": quality_label,
        "category": infer_category(filename, cap_state.get("mime", "")),
        "total_bytes": int(size_bytes),
        "supports_range": supports_range,
        "auto_extract": auto_extract,
        "host_key": hkey,
        "extra_headers": extra_headers,
        "status": "queued" if engine == "http" else "downloading",
    }
    fields = getattr(DownloadItem, "__dataclass_fields__", {})
    if "route_id" in fields:
        dl_kwargs["route_id"] = str(cap_state.get("route_id") or "direct") or "direct"
    if "route_label" in fields:
        dl_kwargs["route_label"] = _sanitize_route_label(str(cap_state.get("route_label") or ""))
    return DownloadItem(**dl_kwargs)


_HOST_ALIAS_GROUPS: tuple[frozenset[str], ...] = (
    frozenset({"rg.to", "rapidgator.net"}),
    frozenset({"ddl.to", "ddownload.com"}),
    frozenset({"k2s.cc", "keep2share.cc"}),
    frozenset({"send.cm", "send.now"}),
    frozenset({"yadi.sk", "yandex.com", "yandex.ru"}),
    frozenset({"katfile.com", "katfile.cloud", "katfile.online", "katfile.biz", "katfile.cc"}),
    frozenset({"vikingfile.com", "vik1ngf1le.online", "vik1ngf1le.site", "vikingf1le.us.to", "vikingfile.org"}),
    frozenset({"qiwi.gg", "spyderrock.com", "qiwi.lol"}),
    frozenset({"buzzheavier.com", "bzzhr.co"}),
    frozenset({"1drv.ms", "live.com", "sharepoint.com", "onedrive.com"}),
    frozenset({"dropbox.com", "dropboxusercontent.com"}),
    frozenset({"box.com", "boxcloud.com"}),
    frozenset({
        "bunkr.si", "bunkr.sk", "bunkr.cr", "bunkr.la", "bunkr.ph", "bunkr.black",
        "bunkr.red", "bunkr.ru", "bunkr.ac", "bunkr.cat", "bunkr.fi", "bunkr.is",
        "bunkr.pk", "bunkr.ps", "bunkr.ws", "bunkrr.su", "bunkr-albums.io",
    }),
    frozenset({"cyberdrop.me", "cyberdrop.cr", "cyberdrop.cc", "cyberdrop.to"}),
)


_GENERIC_SLD_NAMES: frozenset[str] = frozenset({
    "files", "file", "cloud", "drive", "download", "downloads", "media",
    "video", "share", "data", "cdn", "link", "links", "site", "page",
    "host", "server", "storage", "upload", "uploads", "free", "direct",
    "example", "localhost", "test", "app", "web", "content", "static",
})


_AD_SLD_FALLBACK_TLDS: frozenset[str] = frozenset({
    "shop", "click", "top", "buzz", "xyz", "icu", "cfd", "sbs", "cyou",
    "pw", "rest", "fun", "monster", "bar", "quest", "autos", "bond",
    "hair", "beauty", "skin", "makeup", "boats", "homes",
})


def _same_host_family(reg_a: str, reg_b: str) -> bool:
    if not reg_a or not reg_b:
        return False
    if reg_a == reg_b:
        return True
    for group in _HOST_ALIAS_GROUPS:
        if reg_a in group and reg_b in group:
            return True
    # Domains with explicit alias groups must not cross-match unrelated TLDs (e.g. dropbox.com vs dropbox.xyz)
    if any((reg_a in group) or (reg_b in group) for group in _HOST_ALIAS_GROUPS):
        return False
    sld_a, tld_a = reg_a.split(".", 1) if "." in reg_a else ("", "")
    sld_b, tld_b = reg_b.split(".", 1) if "." in reg_b else ("", "")
    if (
        sld_a
        and sld_a == sld_b
        and len(sld_a) >= 4
        and sld_a not in _GENERIC_SLD_NAMES
        and tld_a not in _AD_SLD_FALLBACK_TLDS
        and tld_b not in _AD_SLD_FALLBACK_TLDS
    ):
        return True
    return False


def is_allowed_capture_navigation(target_url: str, base_url: str) -> bool:
    """Allow same-site / host-alias redirects and human-verification/auth origins; block third-party ad popups."""
    clean = (target_url or "").strip()
    if not clean:
        return True
    low = clean.lower()
    if low == "about:blank" or low.startswith("about:srcdoc"):
        return True
    parsed = urlparse(clean)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return False
    host = (parsed.hostname or "").lower()
    if not host:
        return False
    if is_known_ad_url(clean) or is_blocked_internal_capture_target(clean, base_url):
        return False
    if any(host == dom or host.endswith(f".{dom}") for dom in _ALLOWED_AUTH_CHALLENGE_SUFFIXES):
        return True
    base_host = (urlparse(base_url or "").hostname or "").lower()
    if not base_host:
        return False
    return _same_host_family(_registrable_domain(host), _registrable_domain(base_host))


CONTENT_BLOCKER_RULES_JSON = json.dumps(
    [
        {"trigger": {"url-filter": ".*fundingchoicesmessages\\.google\\.com.*"}, "action": {"type": "block"}},
        {"trigger": {"url-filter": ".*quantcast\\.mgr\\.consensu\\.org.*"}, "action": {"type": "block"}},
        {"trigger": {"url-filter": ".*cdn\\.cookielaw\\.org.*"}, "action": {"type": "block"}},
        {"trigger": {"url-filter": ".*sdk\\.privacy-center\\.org.*"}, "action": {"type": "block"}},
        {"trigger": {"url-filter": ".*pagead2\\.googlesyndication\\.com.*"}, "action": {"type": "block"}},
        {"trigger": {"url-filter": ".*doubleclick\\.net.*"}, "action": {"type": "block"}},
        {"trigger": {"url-filter": ".*adnxs\\.com.*"}, "action": {"type": "block"}},
        {"trigger": {"url-filter": ".*popads\\.net.*"}, "action": {"type": "block"}},
        {"trigger": {"url-filter": ".*popcash\\.net.*"}, "action": {"type": "block"}},
        {"trigger": {"url-filter": ".*propellerads\\.com.*"}, "action": {"type": "block"}},
        {"trigger": {"url-filter": ".*exoclick\\.com.*"}, "action": {"type": "block"}},
        {"trigger": {"url-filter": ".*hilltopads\\.net.*"}, "action": {"type": "block"}},
        {"trigger": {"url-filter": ".*monetag\\.com.*"}, "action": {"type": "block"}},
        {"trigger": {"url-filter": ".*acscdn\\.com.*"}, "action": {"type": "block"}},
        {"trigger": {"url-filter": ".*onclickalgo\\.com.*"}, "action": {"type": "block"}},
    ]
)


def _build_cdp_blocked_url_patterns() -> tuple[str, ...]:
    patterns: list[str] = []
    seen: set[str] = set()
    extra_domains = (
        "fundingchoicesmessages.google.com",
        "quantcast.mgr.consensu.org",
        "cdn.cookielaw.org",
        "sdk.privacy-center.org",
    )
    for dom in (*_KNOWN_AD_DOMAIN_SUFFIXES, *extra_domains):
        for pat in (f"*://*.{dom}/*", f"*://{dom}/*"):
            if pat not in seen:
                seen.add(pat)
                patterns.append(pat)
    return tuple(patterns)


CDP_BLOCKED_AD_URL_PATTERNS: tuple[str, ...] = _build_cdp_blocked_url_patterns()

HUMAN_GATE_BANNER_TEXT = (
    "Human verification required — complete the check in the browser window; "
    "AetherDL will capture the download automatically afterward"
)


def classify_hidden_probe_action(raw_json: str) -> str:
    """Map hidden DOM probe result JSON into `'reveal'`, `'wait_download'`, or `'retry_or_reveal'`."""
    try:
        data = json.loads(raw_json) if raw_json else {}
    except Exception:
        return "retry_or_reveal"
    state = str(data.get("state") or "")
    if state == "human_gate":
        return "reveal"
    if state in ("clicked", "already_clicked"):
        return "wait_download"
    return "retry_or_reveal"
