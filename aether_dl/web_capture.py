# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""In-app WebKitGTK 6.0 / cross-platform Chromium & Edge CDP verification browser & download interceptor."""

from __future__ import annotations

import base64
import inspect
import ipaddress
import json
import os
import re
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
import uuid
import webbrowser
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Any, Callable
from urllib.parse import parse_qsl, quote, unquote, urlparse

import httpx

from .cookies import clear_capture_cookies, save_capture_cookies
from .debrid import is_debrid_only_host
from .host_resolvers import is_file_host
from .link_analyzer import is_ad_shortener_host, is_media_host
from .models import DownloadItem
from .net_utils import (
    USER_AGENT,
    _MULTI_LABEL_TLDS,
    filename_from_url,
    infer_category,
    is_direct_extension,
    parse_content_disposition,
    probe_http,
    sanitize_filename,
)
from .platform_utils import data_home
from .quotas import host_key_from_url

if TYPE_CHECKING:
    from .bridge import Bridge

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

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
_CREATE_NEW_PROCESS_GROUP = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)


def _has_webkit_gtk() -> bool:
    """Return True only when running on non-Windows with live GTK4 + WebKitGTK 6.0 bindings."""
    return bool(_HAS_WEBKIT_GTK and sys.platform != "win32" and WebKit is not None and Gtk is not None)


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
    from .downloader import DEBRID_CDN_HINTS, SINGLE_CONNECTION_HOSTS, _host_matches_token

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
    ".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".xz", ".txz", ".bz2",
    ".iso", ".dmg", ".exe", ".msi", ".deb", ".rpm", ".apk", ".appimage", ".bin",
    ".mp4", ".mkv", ".webm", ".avi", ".mov", ".mp3", ".flac", ".wav", ".m4a",
    ".pdf", ".epub", ".pkg",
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
    r"^(?:(?:pr|dl|fs|cdn|store|storage|download|files|get|srv|server|node|edge)\d*|[a-z]\d+|[a-z]-\d*)[.-]"
)
_PREINTERCEPT_SAME_HOST_DL_RE = re.compile(r"^/download/([a-z0-9_-]{4,})/?$")
_PREINTERCEPT_TRAILING_DL_RE = re.compile(r"^/[a-z0-9_-]{4,}/download/?$")
_PREINTERCEPT_TOKEN_QUERY_KEYS = ("key", "token", "hash", "sig", "expires", "download", "attachment", "file")
_PREINTERCEPT_CDN_HOSTS = (
    "drive.usercontent.google.com",
    "objects.githubusercontent.com",
    "real-debrid.com",
    "rdeb.io",
    "alldebrid.com",
    "torbox.app",
    "debrid-link.com",
    "premiumize.me",
    "energycdn.com",
    "r2.dev",
    "r2.cloudflarestorage.com",
    "backblazeb2.com",
    "s3.amazonaws.com",
    "b-cdn.net",
    "fikper-cdn.net",
    "fikper-cdn.com",
)


_PREINTERCEPT_BYPASS_LOCK = threading.Lock()
_PREINTERCEPT_BYPASS: dict[str, float] = {}
_PREINTERCEPT_BYPASS_TTL = 300.0


def _preintercept_bypass_key(url: str) -> str:
    host = (urlparse(url or "").hostname or "").lower()
    return _registrable_domain(host) if host else ""


def mark_preintercept_bypass(url: str) -> None:
    """Temporarily bypass Chromium Fetch pre-intercept for a host after a Captured HTTP handoff failed."""
    key = _preintercept_bypass_key(url)
    if not key:
        return
    with _PREINTERCEPT_BYPASS_LOCK:
        _PREINTERCEPT_BYPASS[key] = time.monotonic() + _PREINTERCEPT_BYPASS_TTL


def is_preintercept_bypassed(url: str) -> bool:
    """Return True if pre-intercept is temporarily bypassed for url's registrable domain."""
    key = _preintercept_bypass_key(url)
    if not key:
        return False
    now = time.monotonic()
    with _PREINTERCEPT_BYPASS_LOCK:
        exp = _PREINTERCEPT_BYPASS.get(key)
        if exp is None:
            return False
        if now >= exp:
            _PREINTERCEPT_BYPASS.pop(key, None)
            return False
        return True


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
    if is_known_ad_url(clean):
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
    # Never pre-intercept OAuth / SSO / login callbacks carrying ?token= or ?key=
    if any(k in ("client_id", "redirect_uri", "response_type", "oauth_token", "samlrequest", "code_challenge") for k, _ in query_items):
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
    if orig_host and host == orig_host and path_low == orig_path:
        return False

    is_cdn_host = any(host == dom or host.endswith(f".{dom}") for dom in _PREINTERCEPT_CDN_HOSTS)
    if host == "drive.usercontent.google.com":
        has_gdrive_confirm = any(k in ("confirm", "uuid") and bool(v) for k, v in query_items)
        if not has_gdrive_confirm:
            is_cdn_host = False
    is_server_sub = (not host.startswith(_PREINTERCEPT_HTML_SUBDOMAINS)) and bool(_PREINTERCEPT_SERVER_SUBDOMAIN_RE.match(host))
    if path_low.startswith("/file/") and not (is_cdn_host or is_server_sub or has_attachment_query or has_bare_download_flag):
        return False

    cur_parsed = urlparse(current_url or "")
    cur_host = (cur_parsed.hostname or "").lower()
    reg_target = _registrable_domain(host)
    same_site = any(
        ref_host and reg_target == _registrable_domain(ref_host)
        for ref_host in (orig_host, cur_host)
    )

    # A. Known CDN / attachment disposition / dedicated file-server subdomain (same-site or cross-domain)
    if is_cdn_host or has_attachment_query:
        return True
    non_file_api_tail = path_low.endswith(("/info", "/thumbnail", "/preview", "/status", "/check"))
    if same_site and host != orig_host and is_server_sub and path_low != "/" and not non_file_api_tail:
        return True
    if orig_host and host != orig_host and is_server_sub and not non_file_api_tail and (
        "/dl/" in path_low or "/download" in path_low or "/d/" in path_low or "/get/" in path_low or has_token_query
    ):
        return True

    # B. Same-host extensionless file download endpoints (e.g. /api/file/<id>?download, /download/<id>, /<id>/download)
    if path_low.startswith(("/api/file/", "/api/files/")) and not non_file_api_tail:
        return True
    if same_site and orig_host:
        m_dl = _PREINTERCEPT_SAME_HOST_DL_RE.match(path_low)
        if m_dl and m_dl.group(1) not in _PREINTERCEPT_NON_DL_SEGMENTS:
            return True
        if _PREINTERCEPT_TRAILING_DL_RE.match(path_low):
            return True

    # C. Binary or split-archive file extension with download signal (CDN/IP storage, 302 redirect, download path, or token query)
    is_split_ext = bool(re.search(r"\.(?:\d{3}|r\d{2})$", path_low))
    if path_low.endswith(_PREINTERCEPT_BIN_EXTS) or is_split_ext:
        if (
            (orig_host and host != orig_host)
            or is_redirect
            or "/download" in path_low
            or "/dl/" in path_low
            or "/d/" in path_low
            or "/get/" in path_low
            or has_token_query
        ):
            return True

    # C2. Direct IP-based storage node (common on XFileSharing Pro mirrors such as DailyUploads/UsersDrive/Katfile)
    if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", host) and (
        "/d/" in path_low or "/dl/" in path_low or "/files/" in path_low or "/download" in path_low
    ):
        return True

    # D. 302 redirect directly into a download/CDN endpoint (including POST -> 302 to an external storage CDN)
    if is_redirect:
        if same_site and cur_host and host != cur_host and is_server_sub:
            return True
        if "/download" in path_low or "/dl/" in path_low or "/d/" in path_low or "/cdn" in path_low or has_token_query:
            return True
        if (redirect_from_method or "").upper() == "POST":
            prev_parsed = urlparse(redirect_from_url or "")
            prev_host = (prev_parsed.hostname or "").lower()
            prev_path = (prev_parsed.path or "/").lower()
            if (
                prev_host
                and host != prev_host
                and not host.startswith("www.")
                and path_low != "/"
                and not any(tok in prev_path for tok in ("/captcha", "/login", "/auth", "/verify", "/register"))
                and not path_low.startswith(("/login", "/auth", "/register", "/captcha", "/verify", "/account", "/user"))
            ):
                return True

    return False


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


def is_known_ad_url(url: str) -> bool:
    """Return True when url points to a known popunder / ad-redirect host."""
    host = (urlparse(url or "").hostname or "").lower()
    if not host:
        return False
    if is_debrid_only_host(url) or is_file_host(url):
        return False
    if any(host == dom or host.endswith(f".{dom}") for dom in _KNOWN_AD_DOMAIN_SUFFIXES):
        return True
    if re.search(r"(?:^|\.)[a-z0-9]{7,}\.(?:shop|click|top|buzz)$", host):
        return True
    return False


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
    ("chromium", "Chromium", "Chromium", ("chromium", "chromium-browser"), ("org.chromium.Chromium", "io.github.ungoogled_software.ungoogled_chromium")),
    ("brave", "Brave Browser", "Brave", ("brave-browser", "brave"), ("com.brave.Browser",)),
    ("vivaldi", "Vivaldi", "Vivaldi", ("vivaldi-stable", "vivaldi"), ("com.vivaldi.Vivaldi",)),
    ("edge", "Microsoft Edge", "Edge", ("microsoft-edge-stable", "microsoft-edge"), ("com.microsoft.Edge",)),
    ("opera", "Opera", "Opera", ("opera",), ("com.opera.Opera",)),
)


def _safe_which(cmd: str) -> str | None:
    try:
        return shutil.which(cmd)
    except AttributeError:
        # Python 3.15 on POSIX has shutil._winapi = None when sys.platform == 'win32' is mocked in tests
        return None


def _windows_install_roots() -> tuple[str, ...]:
    pf = (os.environ.get("ProgramFiles") or r"C:\Program Files").strip()
    pf86 = (os.environ.get("ProgramFiles(x86)") or r"C:\Program Files (x86)").strip()
    local_app = (
        os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    ).strip()
    out: list[str] = []
    for r in (pf, pf86, local_app):
        if r and r not in out:
            out.append(r)
    return tuple(out)


def _find_windows_browser_binary(names: tuple[str, ...]) -> str | None:
    pf = (os.environ.get("ProgramFiles") or r"C:\Program Files").strip()
    pf86 = (os.environ.get("ProgramFiles(x86)") or r"C:\Program Files (x86)").strip()
    local_app = (
        os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    ).strip()
    roots = _windows_install_roots()
    edge_roots = tuple(dict.fromkeys(r for r in (pf86, pf, local_app) if r))
    vivaldi_roots = tuple(dict.fromkeys(r for r in (local_app, pf, pf86) if r))

    low_names = {n.lower() for n in names}
    which_names: tuple[str, ...]
    cand_paths: list[Path] = []

    if "google-chrome" in low_names or "google-chrome-stable" in low_names:
        which_names = ("chrome.exe", "chrome", "google-chrome")
        for r in roots:
            cand_paths.append(Path(r) / "Google" / "Chrome" / "Application" / "chrome.exe")
        for wn in which_names:
            hit = _safe_which(wn)
            if hit and "\\chromium\\" not in hit.lower() and "/chromium/" not in hit.lower() and Path(hit).is_file():
                return hit
        for cp in cand_paths:
            if cp.is_file():
                return str(cp)
        return None

    if "chromium" in low_names or "chromium-browser" in low_names:
        for wn in ("chromium.exe", "chromium"):
            hit = _safe_which(wn)
            if hit and Path(hit).is_file():
                return hit
        for r in roots:
            cp = Path(r) / "Chromium" / "Application" / "chrome.exe"
            if cp.is_file():
                return str(cp)
        return None

    if "brave" in low_names or "brave-browser" in low_names:
        for wn in ("brave.exe", "brave"):
            hit = _safe_which(wn)
            if hit and Path(hit).is_file():
                return hit
        for r in roots:
            cp = Path(r) / "BraveSoftware" / "Brave-Browser" / "Application" / "brave.exe"
            if cp.is_file():
                return str(cp)
        return None

    if "vivaldi" in low_names or "vivaldi-stable" in low_names:
        for wn in ("vivaldi.exe", "vivaldi"):
            hit = _safe_which(wn)
            if hit and Path(hit).is_file():
                return hit
        for r in vivaldi_roots:
            cp = Path(r) / "Vivaldi" / "Application" / "vivaldi.exe"
            if cp.is_file():
                return str(cp)
        return None

    if "microsoft-edge" in low_names or "microsoft-edge-stable" in low_names or "msedge" in low_names or "msedge.exe" in low_names:
        for wn in ("msedge.exe", "msedge"):
            hit = _safe_which(wn)
            if hit and Path(hit).is_file():
                return hit
        for r in edge_roots:
            cp = Path(r) / "Microsoft" / "Edge" / "Application" / "msedge.exe"
            if cp.is_file():
                return str(cp)
        return None

    if "opera" in low_names:
        for wn in ("opera.exe", "opera"):
            hit = _safe_which(wn)
            if hit and Path(hit).is_file():
                return hit
        if local_app:
            for sub in (
                Path(local_app) / "Programs" / "Opera" / "launcher.exe",
                Path(local_app) / "Programs" / "Opera" / "opera.exe",
                Path(local_app) / "Programs" / "Opera GX" / "launcher.exe",
            ):
                if sub.is_file():
                    return str(sub)
        for r in roots:
            for exe_n in ("launcher.exe", "opera.exe"):
                cp = Path(r) / "Opera" / exe_n
                if cp.is_file():
                    return str(cp)
        return None

    for name in names:
        for cand_name in (name, f"{name}.exe") if not name.lower().endswith(".exe") else (name,):
            hit = _safe_which(cand_name)
            if hit and Path(hit).is_file():
                return hit
    return None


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


def detect_capture_browsers(preferred: str = "auto") -> dict[str, Any]:
    """Detect available real Chromium/Edge browsers (Windows/Linux/Flatpak) and built-in WebKitGTK."""
    pref = (preferred or "auto").strip().lower()
    if pref not in VALID_CAPTURE_BROWSERS:
        pref = "auto"

    specs: list[dict[str, Any]] = []
    for bid, full_name, short_name, bins, fp_ids in _CAPTURE_BROWSER_DEFS:
        bin_path = _find_browser_binary(bins)
        fp_id = _find_flatpak_app(fp_ids) if not bin_path else None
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

    webkit_avail = _has_webkit_gtk()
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
        domain = str(c.get("domain") or "").lower().lstrip(".")
        if not domain or (req_host != domain and not req_host.endswith(f".{domain}")):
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


_CRED_IN_URL_RE = re.compile(r"(://)[^/@\s]+@")
_BARE_CRED_IN_LABEL_RE = re.compile(r"(?<![A-Za-z0-9._-])[^/\s:@]+:[^/\s@]+@(?=[A-Za-z0-9.\[-])")


def _sanitize_route_label(label: str) -> str:
    """Ensure route_label never carries embedded user:pass@ credentials."""
    if not label:
        return ""
    cleaned = _CRED_IN_URL_RE.sub(r"\1", str(label).strip())
    return _BARE_CRED_IN_LABEL_RE.sub("", cleaned).strip()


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
    """Return (proxy_server_arg, auth_user, auth_pass) for Chromium CLI + CDP Fetch auth."""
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
            from . import proxy_manager as _pm_mod  # type: ignore[attr-defined]

            if hasattr(_pm_mod, "ensure_chromium_proxy_endpoint"):
                ep = _pm_mod.ensure_chromium_proxy_endpoint(route_spec)
                if isinstance(ep, tuple) and len(ep) == 3:
                    return (str(ep[0] or "").strip(), str(ep[1] or ""), str(ep[2] or ""))
        except Exception:
            pass
    cli_scheme = "socks5" if scheme in ("socks5", "socks5h", "socks") else (scheme if scheme in ("http", "https") else "http")
    hp = _format_host_port(meta["host"], meta["port"])
    return (f"{cli_scheme}://{hp}", user, pw)


def _probe_with_optional_proxy(
    url: str,
    *,
    extra_headers: dict[str, str] | None = None,
    user_agent: str = USER_AGENT,
    proxy_url: str = "",
) -> dict[str, Any]:
    """Call probe_http forwarding proxy_url when supported by probe_http."""
    clean_proxy = (proxy_url or "").strip()
    if clean_proxy:
        try:
            sig = inspect.signature(probe_http)
            accepts_proxy = (
                "proxy_url" in sig.parameters
                or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
            )
        except (TypeError, ValueError):
            accepts_proxy = True
        if accepts_proxy:
            try:
                return probe_http(
                    url,
                    extra_headers=extra_headers,
                    user_agent=user_agent,
                    proxy_url=clean_proxy,
                )
            except TypeError:
                pass
    return probe_http(url, extra_headers=extra_headers, user_agent=user_agent)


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
)


def _same_host_family(reg_a: str, reg_b: str) -> bool:
    if reg_a == reg_b:
        return True
    for group in _HOST_ALIAS_GROUPS:
        if reg_a in group and reg_b in group:
            return True
    if ("bunkr" in reg_a and "bunkr" in reg_b) or ("cyberdrop" in reg_a and "cyberdrop" in reg_b):
        return True
    return False


def is_allowed_capture_navigation(target_url: str, base_url: str) -> bool:
    """Allow same-site / host-alias redirects and human-verification/auth origins; block third-party ad popups."""
    clean = (target_url or "").strip()
    if not clean or clean.startswith("about:"):
        return True
    parsed = urlparse(clean)
    scheme = (parsed.scheme or "").lower()
    if scheme in ("blob", "data"):
        return True
    if scheme not in ("http", "https"):
        return False
    host = (parsed.hostname or "").lower()
    if not host:
        return False
    if any(host == dom or host.endswith(f".{dom}") for dom in _ALLOWED_AUTH_CHALLENGE_SUFFIXES):
        return True
    base_host = (urlparse(base_url or "").hostname or "").lower()
    if not base_host:
        return True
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

CMP_HIDE_CSS = """
.fc-consent-root,
#qc-cmp2-container,
.qc-cmp2-container,
#onetrust-consent-sdk,
#didomi-host,
.osano-cm-window {
    display: none !important;
    visibility: hidden !important;
    pointer-events: none !important;
}
html, body {
    overflow: auto !important;
}
"""

CMP_AUTO_REJECT_JS = """
(() => {
  const hasHumanGate = () => !!document.querySelector(
    'iframe[src*="challenges.cloudflare.com"],iframe[src*="turnstile"],iframe[src*="hcaptcha"],iframe[src*="recaptcha"],iframe[src*="arkoselabs"],iframe[src*="funcaptcha"],iframe[src*="geetest"],iframe[src*="friendlycaptcha"],.cf-turnstile,.h-captcha,.g-recaptcha,.frc-captcha,altcha-widget,#cf-challenge-running,#challenge-running,#challenge-stage,.captcha_code,input[name="cf-turnstile-response"],[id^="cf-chl-widget-"]'
  );
  const clickReject = () => {
    if (hasHumanGate()) return true;
    const els = document.querySelectorAll('button, a, [role="button"]');
    for (const el of els) {
      const txt = (el.innerText || el.textContent || '').trim().toLowerCase();
      if (txt === 'do not consent' || txt === 'reject all' || txt === 'decline all') {
        try { el.click(); return true; } catch (_) {}
      }
    }
    return false;
  };
  if (!clickReject()) {
    setTimeout(clickReject, 400);
    setTimeout(clickReject, 1200);
  }
})();
"""

ANTI_OVERLAY_POPUP_GUARD_JS = r"""
(() => {
  if (window.__aetherOverlayGuardInstalled) return;
  window.__aetherOverlayGuardInstalled = true;

  const AD_DOMAINS = [
    'popads.net', 'popcash.net', 'propellerads.com', 'exoclick.com',
    'hilltopads.net', 'monetag.com', 'acscdn.com', 'onclickalgo.com',
    'doubleclick.net', 'googlesyndication.com', 'adnxs.com',
    'juicyads.com', 'trafficjunky.com'
  ];
  const AUTH_DOMAINS = [
    'cloudflare.com', 'challenges.cloudflare.com', 'hcaptcha.com',
    'recaptcha.net', 'ddos-guard.net', 'geetest.com', 'arkoselabs.com',
    'friendlycaptcha.com', 'google.com', 'gstatic.com', 'googleapis.com',
    'googleusercontent.com', 'microsoftonline.com', 'live.com'
  ];
  const CDN_DOMAINS = [
    'drive.usercontent.google.com', 'objects.githubusercontent.com',
    'real-debrid.com', 'rdeb.io', 'alldebrid.com', 'torbox.app',
    'debrid-link.com', 'premiumize.me', 'energycdn.com', 'r2.dev',
    'r2.cloudflarestorage.com', 'backblazeb2.com', 's3.amazonaws.com',
    'b-cdn.net', 'fikper-cdn.net', 'fikper-cdn.com'
  ];
  const ALIAS_GROUPS = [
    ['rg.to', 'rapidgator.net'],
    ['ddl.to', 'ddownload.com'],
    ['k2s.cc', 'keep2share.cc'],
    ['send.cm', 'send.now'],
    ['buzzheavier.com', 'bzzhr.co'],
    ['katfile.com', 'katfile.cloud', 'katfile.online', 'katfile.biz', 'katfile.cc']
  ];
  const GATE_SEL = [
    'iframe[src*="challenges.cloudflare.com"]',
    'iframe[src*="turnstile"]',
    'iframe[src*="hcaptcha"]',
    'iframe[src*="recaptcha"]',
    'iframe[src*="arkoselabs"]',
    'iframe[src*="funcaptcha"]',
    'iframe[src*="geetest"]',
    'iframe[src*="friendlycaptcha"]',
    '.cf-turnstile',
    '#turnstile-wrapper',
    '.h-captcha',
    '.g-recaptcha',
    '.frc-captcha',
    'altcha-widget',
    '#cf-challenge-running',
    '#challenge-running',
    '#challenge-stage',
    '.captcha_code',
    'input[name="cf-turnstile-response"]',
    '[id^="cf-chl-widget-"]'
  ].join(',');

  const hasHumanGate = () => {
    try {
      if (document.querySelector(GATE_SEL)) return true;
      const imgs = document.querySelectorAll('img');
      for (const im of imgs) {
        if ((im.getAttribute('src') || '').toLowerCase().includes('captcha')) return true;
      }
      const inps = document.querySelectorAll('input');
      for (const inp of inps) {
        if ((inp.getAttribute('name') || '').toLowerCase().includes('captcha')) return true;
      }
    } catch (_) {}
    return false;
  };

  const matchesDomainList = (host, list) => {
    const h = (host || '').toLowerCase();
    return list.some((d) => h === d || h.endsWith('.' + d));
  };

  const isAdHost = (host) => {
    const h = (host || '').toLowerCase();
    if (!h) return false;
    if (matchesDomainList(h, AD_DOMAINS)) return true;
    return /(?:^|\.)[a-z0-9]{7,}\.(?:shop|click|top|buzz)$/i.test(h);
  };

  const regDomain = (host) => {
    const h = (host || '').toLowerCase().replace(/\.$/, '');
    if (!h || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(h)) return h;
    const parts = h.split('.').filter(Boolean);
    if (parts.length <= 2) return h;
    const tail2 = parts.slice(-2).join('.');
    if (['co.uk', 'org.uk', 'com.au', 'co.jp', 'com.br', 'com.sg', 'us.to'].includes(tail2) && parts.length >= 3) {
      return parts.slice(-3).join('.');
    }
    return tail2;
  };

  const sameFamily = (a, b) => {
    const ra = regDomain(a);
    const rb = regDomain(b);
    if (!ra || !rb || ra === rb) return true;
    return ALIAS_GROUPS.some((g) => g.includes(ra) && g.includes(rb));
  };

  const resolveUrl = (raw, base) => {
    const s = String(raw || '').trim();
    if (typeof URL === 'function') {
      return new URL(s, base);
    }
    let full = s;
    if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(s)) {
      const bm = String(base || '').match(/^([a-zA-Z][a-zA-Z0-9+.-]*:)\/\/([^/?#]+)(\/[^?#]*)?/);
      if (!bm) throw new Error('Invalid base URL');
      if (s.startsWith('//')) full = bm[1] + s;
      else if (s.startsWith('/')) full = bm[1] + '//' + bm[2] + s;
      else {
        const dir = (bm[3] || '/').replace(/[^/]*$/, '');
        full = bm[1] + '//' + bm[2] + dir + s;
      }
    }
    const m = full.match(/^([a-zA-Z][a-zA-Z0-9+.-]*:)\/\/([^/?#]+)(\/[^?#]*)?(\?[^#]*)?(#.*)?$/);
    if (!m) throw new Error('Invalid URL');
    const hostPort = m[2].replace(/^.*@/, '');
    const hostname = hostPort.startsWith('[')
      ? hostPort.slice(0, hostPort.indexOf(']') + 1)
      : hostPort.split(':')[0];
    const pathname = m[3] || '/';
    const search = m[4] || '';
    const hash = m[5] || '';
    return { protocol: m[1].toLowerCase(), hostname: hostname.toLowerCase(), pathname, search, hash, href: full };
  };

  const origOpen = window.open;
  if (typeof origOpen === 'function') {
    window.open = function(url, target, features) {
      try {
        const raw = String(url || '').trim();
        if (raw && !raw.startsWith('about:') && !raw.startsWith('blob:') && !raw.startsWith('data:')) {
          const u = resolveUrl(raw, window.location.href);
          const h = (u.hostname || '').toLowerCase();
          if (isAdHost(h)) return null;
          const p = (u.pathname || '').toLowerCase();
          const allowCdn = matchesDomainList(h, CDN_DOMAINS) || /\/(?:dl|d|download)\b/.test(p);
          const allowAuth = matchesDomainList(h, AUTH_DOMAINS);
          if (h && !allowAuth && !allowCdn && !sameFamily(h, window.location.hostname)) {
            return null;
          }
        }
      } catch (_) {
        return null;
      }
      return origOpen.call(window, url, target, features);
    };
  }

  const PROTECTED_RE = /turnstile|recaptcha|hcaptcha|funcaptcha|friendlycaptcha|frc-captcha|captcha|securimage|cf-challenge|challenge-running|challenge-stage|arkose|geetest|altcha|consent|onetrust|qc-cmp|didomi|osano/i;

  const isProtectedOverlay = (el) => {
    let cur = el;
    while (cur && cur.nodeType === 1) {
      const tag = (cur.tagName || '').toUpperCase();
      if (tag === 'FORM' || tag === 'IFRAME') return true;
      const meta = (cur.id || '') + ' ' + String(cur.className || '');
      if (PROTECTED_RE.test(meta)) return true;
      cur = cur.parentElement;
    }
    try {
      if (el.querySelector('form, input, button, select, textarea, iframe, altcha-widget')) return true;
    } catch (_) {}
    return false;
  };

  const hasVisibleChildren = (el) => {
    const txt = (el.innerText || el.textContent || '').trim();
    if (txt.length > 0) return true;
    const chs = el.children || [];
    for (let i = 0; i < chs.length; i++) {
      const ch = chs[i];
      try {
        const st = window.getComputedStyle(ch);
        if (st && st.display !== 'none' && st.visibility !== 'hidden' && parseFloat(st.opacity || '1') >= 0.05) {
          const r = ch.getBoundingClientRect();
          if (r.width > 2 && r.height > 2) return true;
        }
      } catch (_) {
        return true;
      }
    }
    return false;
  };

  const neutralizeOverlays = () => {
    if (hasHumanGate()) return;
    const vw = window.innerWidth || (document.documentElement ? document.documentElement.clientWidth : 0) || 0;
    const vh = window.innerHeight || (document.documentElement ? document.documentElement.clientHeight : 0) || 0;
    if (vw <= 0 || vh <= 0) return;
    const nodes = document.querySelectorAll('a, div');
    const limit = Math.min(nodes.length, 300);
    for (let i = 0; i < limit; i++) {
      const el = nodes[i];
      if (!el || el.getAttribute('data-aether-overlay-neutralized') === '1') continue;
      if (isProtectedOverlay(el)) continue;
      let st;
      try { st = window.getComputedStyle(el); } catch (_) { continue; }
      if (!st || st.position !== 'fixed' || st.pointerEvents === 'none') continue;
      if (st.display === 'none' || st.visibility === 'hidden') continue;
      const z = parseInt(st.zIndex, 10);
      if (!(z > 999)) continue;
      const op = parseFloat(st.opacity === '' || st.opacity === undefined ? '1' : st.opacity);
      if (!(op < 0.05)) continue;
      if ((el.tagName || '').toUpperCase() === 'A') {
        const href = (el.getAttribute('href') || '').trim();
        if (href && !href.startsWith('#') && !href.toLowerCase().startsWith('javascript:')) {
          try {
            const u = resolveUrl(href, window.location.href);
            if (!isAdHost(u.hostname) && sameFamily(u.hostname, window.location.hostname)) continue;
          } catch (_) {}
        }
      }
      let rect;
      try { rect = el.getBoundingClientRect(); } catch (_) { continue; }
      if (rect.width < vw * 0.85 || rect.height < vh * 0.85) continue;
      if (hasVisibleChildren(el)) continue;
      try {
        el.style.setProperty('pointer-events', 'none', 'important');
        el.setAttribute('data-aether-overlay-neutralized', '1');
      } catch (_) {}
    }
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', neutralizeOverlays, { once: true });
  } else {
    neutralizeOverlays();
  }
  setTimeout(neutralizeOverlays, 600);
  setTimeout(neutralizeOverlays, 1800);
})();
"""

CHROMIUM_NEW_DOC_GUARD_JS = (
    "window.__aetherCdpTrustedClick = true;\n"
    "(() => {\n"
    "  const injectCmpCss = () => {\n"
    "    try {\n"
    "      if (document.querySelector('iframe[src*=\"challenges.cloudflare.com\"],iframe[src*=\"turnstile\"],iframe[src*=\"hcaptcha\"],iframe[src*=\"recaptcha\"],iframe[src*=\"arkoselabs\"],iframe[src*=\"funcaptcha\"],iframe[src*=\"geetest\"],iframe[src*=\"friendlycaptcha\"],.cf-turnstile,.h-captcha,.g-recaptcha,.frc-captcha,altcha-widget,#cf-challenge-running,#challenge-running,#challenge-stage,.captcha_code,input[name=\"cf-turnstile-response\"],[id^=\"cf-chl-widget-\"]')) return;\n"
    "      const root = document.head || document.documentElement;\n"
    "      if (!root || root.querySelector('style[data-aether-cmp]')) return;\n"
    "      const st = document.createElement('style');\n"
    "      st.setAttribute('data-aether-cmp', '1');\n"
    f"      st.textContent = {json.dumps(CMP_HIDE_CSS)};\n"
    "      root.appendChild(st);\n"
    "    } catch (_) {}\n"
    "  };\n"
    "  if (document.readyState === 'loading') {\n"
    "    document.addEventListener('DOMContentLoaded', injectCmpCss, { once: true });\n"
    "  } else {\n"
    "    injectCmpCss();\n"
    "  }\n"
    "})();\n"
    + CMP_AUTO_REJECT_JS
    + "\n"
    + ANTI_OVERLAY_POPUP_GUARD_JS
)

FLOW_ASSISTANT_PROBE_JS = r"""
(() => {
  const locHref = String((window.location && window.location.href) || '');
  const locHost = String((window.location && window.location.hostname) || '').toLowerCase();
  if (!locHost || locHref.startsWith('about:')) {
    return JSON.stringify({ state: 'idle', reason: 'blank_page' });
  }

  // ---- Step A: Strict Human-Gate Check FIRST (NEVER solve, click, wait out, or bypass!) ----
  // Ignore unrevealed Step-2 modals hidden with display:none/visibility:hidden/[hidden] so Step-1
  // non-CAPTCHA buttons ('Slow Download' / 'Free Download') can advance normally; any non-hidden
  // CAPTCHA/Turnstile/anti-bot element (even 0x0 loading frames) halts immediately with 0 clicks.
  const isNotDisplayHidden = (el) => {
    if (!el || (el.hasAttribute && el.hasAttribute('hidden'))) return false;
    let cur = el;
    while (cur && (cur.nodeType === 1 || cur._isElement)) {
      if (cur.hasAttribute && cur.hasAttribute('hidden')) return false;
      const inlineStyle = String((cur.getAttribute && cur.getAttribute('style')) || '').toLowerCase();
      if (/display\s*:\s*none|visibility\s*:\s*hidden/.test(inlineStyle)) return false;
      try {
        const st = window.getComputedStyle ? window.getComputedStyle(cur) : null;
        if (st && (st.display === 'none' || st.visibility === 'hidden')) {
          return false;
        }
      } catch (_) {}
      cur = cur.parentElement;
    }
    return true;
  };

  const strictGateSelectors = [
    'iframe[src*="challenges.cloudflare.com"]',
    'iframe[src*="turnstile"]',
    'iframe[src*="hcaptcha"]',
    'iframe[src*="recaptcha"]',
    'iframe[src*="arkoselabs"]',
    'iframe[src*="funcaptcha"]',
    'iframe[src*="geetest"]',
    'iframe[src*="friendlycaptcha"]',
    '.cf-turnstile',
    '#turnstile-wrapper',
    '.h-captcha',
    '.g-recaptcha',
    '.frc-captcha',
    'altcha-widget',
    '#cf-challenge-running',
    '#challenge-running',
    '#challenge-stage',
    '.captcha_code',
    'input[type="password"]'
  ].join(',');

  const gateNodes = document.querySelectorAll(strictGateSelectors);
  for (let i = 0; i < gateNodes.length; i++) {
    if (isNotDisplayHidden(gateNodes[i])) {
      return JSON.stringify({ state: 'human_gate', reason: 'gate_selector', url: locHref });
    }
  }
  try {
    const turnstileEls = document.querySelectorAll('input[name="cf-turnstile-response"], [id^="cf-chl-widget-"]');
    for (let i = 0; i < turnstileEls.length; i++) {
      const tel = turnstileEls[i];
      const checkNode = (tel.tagName === 'INPUT' && (tel.getAttribute('type') || tel.type || '').toLowerCase() === 'hidden')
        ? (tel.parentElement || tel)
        : tel;
      if (isNotDisplayHidden(checkNode)) {
        return JSON.stringify({ state: 'human_gate', reason: 'turnstile_widget', url: locHref });
      }
    }
  } catch (_) {}
  try {
    const attrGates = document.querySelectorAll('img[src*="captcha" i], input[name*="captcha" i]');
    for (let i = 0; i < attrGates.length; i++) {
      if (isNotDisplayHidden(attrGates[i])) {
        return JSON.stringify({ state: 'human_gate', reason: 'captcha_attr_selector', url: locHref });
      }
    }
  } catch (_) {}

  const imgs = document.querySelectorAll('img');
  for (let i = 0; i < imgs.length; i++) {
    const im = imgs[i];
    if (!isNotDisplayHidden(im)) continue;
    const meta = (
      (im.getAttribute('src') || '') + ' ' +
      (im.getAttribute('id') || '') + ' ' +
      (im.getAttribute('class') || '') + ' ' +
      (im.getAttribute('alt') || '')
    ).toLowerCase();
    if (meta.includes('captcha') || meta.includes('securimage')) {
      return JSON.stringify({ state: 'human_gate', reason: 'captcha_image', url: locHref });
    }
  }

  const inputs = document.querySelectorAll('input');
  for (let i = 0; i < inputs.length; i++) {
    const inp = inputs[i];
    if (!isNotDisplayHidden(inp)) continue;
    const tp = (inp.getAttribute('type') || inp.type || '').toLowerCase();
    if (tp === 'password') {
      return JSON.stringify({ state: 'human_gate', reason: 'password_input', url: locHref });
    }
    const nm = (inp.getAttribute('name') || '').toLowerCase();
    const meta = (
      nm + ' ' +
      (inp.getAttribute('id') || '') + ' ' +
      (inp.getAttribute('class') || '') + ' ' +
      (inp.getAttribute('placeholder') || '')
    ).toLowerCase();
    if (meta.includes('captcha') || (tp !== 'hidden' && nm === 'code')) {
      return JSON.stringify({ state: 'human_gate', reason: 'captcha_input', url: locHref });
    }
  }

  const getVisibleBodyText = () => {
    if (!document.body) return '';
    if (typeof document.body.innerText === 'string' && document.body.innerText.trim().length > 0) {
      return document.body.innerText.slice(0, 12000);
    }
    const out = [];
    const skipTags = new Set(['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE']);
    const walk = (node) => {
      if (!node || out.join('').length > 12000) return;
      if (node.nodeType === 3) {
        if (node.nodeValue) out.push(node.nodeValue);
        return;
      }
      if (node._isElement || node.nodeType === 1) {
        if (skipTags.has((node.tagName || '').toUpperCase())) return;
        if (!isNotDisplayHidden(node)) return;
        if (typeof node._textContent === 'string' && node._textContent) {
          out.push(node._textContent);
        }
        const ch = node.childNodes || node.children || [];
        for (let i = 0; i < ch.length; i++) walk(ch[i]);
      }
    };
    walk(document.body);
    return out.join(' ').slice(0, 12000);
  };

  const bodyTextRaw = getVisibleBodyText();
  const fullTextLow = ((document.title || '') + '\n' + bodyTextRaw).toLowerCase();
  const gatePhrases = [
    'verify you are human',
    'are you a human',
    'checking your browser',
    'just a moment',
    'complete the captcha',
    'security check',
    'solve the captcha',
    'enter the captcha'
  ];
  for (let i = 0; i < gatePhrases.length; i++) {
    if (fullTextLow.includes(gatePhrases[i])) {
      return JSON.stringify({ state: 'human_gate', reason: gatePhrases[i] });
    }
  }

  // ---- Helper: Host Identification ----
  const regDomain = (host) => {
    const h = (host || '').toLowerCase().replace(/\.$/, '');
    if (!h || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(h)) return h;
    const parts = h.split('.').filter(Boolean);
    if (parts.length <= 2) return h;
    const tail2 = parts.slice(-2).join('.');
    if (['co.uk', 'org.uk', 'com.au', 'co.jp', 'com.br', 'com.sg', 'us.to'].includes(tail2) && parts.length >= 3) {
      return parts.slice(-3).join('.');
    }
    return tail2;
  };

  const inferHostKey = (h) => {
    if (h === '1fichier.com' || h.endsWith('.1fichier.com')) return '1fichier';
    if (h === 'rapidgator.net' || h.endsWith('.rapidgator.net') || h === 'rg.to' || h.endsWith('.rg.to')) return 'rapidgator';
    if (h === 'send.cm' || h.endsWith('.send.cm') || h === 'send.now' || h.endsWith('.send.now')) return 'sendcm';
    if (h === 'datanodes.to' || h.endsWith('.datanodes.to')) return 'datanodes';
    if (h === 'krakenfiles.com' || h.endsWith('.krakenfiles.com')) return 'krakenfiles';
    if (h === 'workupload.com' || h.endsWith('.workupload.com')) return 'workupload';
    if (h === 'buzzheavier.com' || h.endsWith('.buzzheavier.com') || h === 'bzzhr.co' || h.endsWith('.bzzhr.co')) return 'buzzheavier';
    if (h === 'pixeldrain.com' || h.endsWith('.pixeldrain.com')) return 'pixeldrain';
    if (h === 'mediafire.com' || h.endsWith('.mediafire.com')) return 'mediafire';
    if (h === 'ddownload.com' || h.endsWith('.ddownload.com') || h === 'ddl.to' || h.endsWith('.ddl.to')) return 'ddownload';
    if (/(?:^|\.)katfile\.[a-z]+$/.test(h)) return 'katfile';
    if (/(?:^|\.)clicknupload\.[a-z]+$/.test(h)) return 'clicknupload';
    const reg = regDomain(h);
    return (reg.split('.')[0] || h);
  };

  const hostKey = inferHostKey(locHost);
  const hasXfsOp1 = !!document.querySelector('form input[name="op"][value="download1"], input[name="op"][value="download1"]');
  const hasXfsOp2 = !!document.querySelector('form input[name="op"][value="download2"], input[name="op"][value="download2"]');

  // ---- Step B: Host Cooldown / Quota DOM Detection ----
  const parseDurationSeconds = (segment) => {
    const s = String(segment || '').toLowerCase();
    const tryAgain = s.match(/(?:try\s+again\s+in|available\s+in|next\s+download\s+in)\s+([^.!?\n]{1,60})/i);
    const target = tryAgain ? tryAgain[1] : s;
    let total = 0;
    let matched = false;
    const hms = target.match(/\b(\d{1,2}):(\d{2}):(\d{2})\b/);
    if (hms) {
      return parseInt(hms[1], 10) * 3600 + parseInt(hms[2], 10) * 60 + parseInt(hms[3], 10);
    }
    const reUnit = /(\d+)\s*(hours?|hrs?|h|minutes?|mins?|m|seconds?|secs?|s)\b/gi;
    let m;
    while ((m = reUnit.exec(target)) !== null) {
      const val = parseInt(m[1], 10);
      const u = m[2].toLowerCase();
      if (u.startsWith('h')) total += val * 3600;
      else if (u.startsWith('m')) total += val * 60;
      else total += val;
      matched = true;
    }
    return matched ? total : 0;
  };

  const cooldownPatterns = [
    /delay\s+between\s+free\s+downloads[^\n]{0,140}/i,
    /reached\s+your\s+(?:hourly|daily)\s+downloads?\s+limit[^\n]{0,120}/i,
    /you\s+have\s+to\s+wait\s+[^\n]{1,90}?(?:till|until)\s+(?:the\s+)?next\s+download/i,
    /you\s+must\s+wait\s+(?:at\s+least\s+)?(\d+)\s*(hours?|hrs?|minutes?|mins?|seconds?|secs?)[^\n]{0,80}/i,
    /wait\s+\d+\s*(?:hours?|hrs?|minutes?|mins?)[^\n]{0,60}?(?:between\s+downloads|to\s+download\s+for\s+free|before\s+downloading)/i,
    /download\s+limit\s+exceeded[^\n]{0,100}/i,
    /free\s+download\s+quota\s+exceeded[^\n]{0,100}/i
  ];

  for (let i = 0; i < cooldownPatterns.length; i++) {
    const cm = bodyTextRaw.match(cooldownPatterns[i]);
    if (cm) {
      const snippet = cm[0].trim();
      let waitSecs = parseDurationSeconds(snippet);
      if (waitSecs <= 0) {
        const idx = cm.index || 0;
        const windowSlice = bodyTextRaw.slice(idx, idx + 220);
        waitSecs = parseDurationSeconds(windowSlice);
      }
      if (hasXfsOp2 && waitSecs > 0 && waitSecs <= 120 && !/delay\s+between|hourly|daily|limit|between\s+downloads/i.test(snippet)) {
        continue;
      }
      if (waitSecs <= 0) {
        waitSecs = /daily/i.test(snippet) ? 21600 : (/hourly/i.test(snippet) ? 3600 : 1800);
      }
      return JSON.stringify({
        state: 'cooldown',
        host_key: hostKey,
        wait_seconds: waitSecs,
        message: snippet.slice(0, 200)
      });
    }
  }

  // ---- Step C: Safe Per-Hoster Non-CAPTCHA Step Recipes ----
  const AD_DOMAINS = [
    'popads.net', 'popcash.net', 'propellerads.com', 'exoclick.com',
    'hilltopads.net', 'monetag.com', 'acscdn.com', 'onclickalgo.com',
    'doubleclick.net', 'googlesyndication.com', 'adnxs.com',
    'juicyads.com', 'trafficjunky.com'
  ];
  const CDN_DOMAINS = [
    'drive.usercontent.google.com', 'objects.githubusercontent.com',
    'real-debrid.com', 'rdeb.io', 'alldebrid.com', 'torbox.app',
    'debrid-link.com', 'premiumize.me', 'energycdn.com', 'r2.dev',
    'r2.cloudflarestorage.com', 'backblazeb2.com', 's3.amazonaws.com',
    'b-cdn.net', 'fikper-cdn.net', 'fikper-cdn.com'
  ];
  const ALIAS_GROUPS = [
    ['rg.to', 'rapidgator.net'],
    ['ddl.to', 'ddownload.com'],
    ['k2s.cc', 'keep2share.cc'],
    ['send.cm', 'send.now'],
    ['buzzheavier.com', 'bzzhr.co'],
    ['katfile.com', 'katfile.cloud', 'katfile.online', 'katfile.biz', 'katfile.cc']
  ];

  const isAdHost = (h) => {
    const low = (h || '').toLowerCase();
    if (!low) return false;
    if (AD_DOMAINS.some((d) => low === d || low.endsWith('.' + d))) return true;
    return /(?:^|\.)[a-z0-9]{7,}\.(?:shop|click|top|buzz)$/i.test(low);
  };

  const sameFamily = (a, b) => {
    const ra = regDomain(a);
    const rb = regDomain(b);
    if (!ra || !rb || ra === rb) return true;
    return ALIAS_GROUPS.some((g) => g.includes(ra) && g.includes(rb));
  };

  const resolveUrl = (raw, base) => {
    const s = String(raw || '').trim();
    if (typeof URL === 'function') {
      return new URL(s, base);
    }
    let full = s;
    if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(s)) {
      const bm = String(base || '').match(/^([a-zA-Z][a-zA-Z0-9+.-]*:)\/\/([^/?#]+)(\/[^?#]*)?/);
      if (!bm) throw new Error('Invalid base URL');
      if (s.startsWith('//')) full = bm[1] + s;
      else if (s.startsWith('/')) full = bm[1] + '//' + bm[2] + s;
      else {
        const dir = (bm[3] || '/').replace(/[^/]*$/, '');
        full = bm[1] + '//' + bm[2] + dir + s;
      }
    }
    const m = full.match(/^([a-zA-Z][a-zA-Z0-9+.-]*:)\/\/([^/?#]+)(\/[^?#]*)?(\?[^#]*)?(#.*)?$/);
    if (!m) throw new Error('Invalid URL');
    const hostPort = m[2].replace(/^.*@/, '');
    const hostname = hostPort.startsWith('[')
      ? hostPort.slice(0, hostPort.indexOf(']') + 1)
      : hostPort.split(':')[0];
    const pathname = m[3] || '/';
    const search = m[4] || '';
    const hash = m[5] || '';
    return { protocol: m[1].toLowerCase(), hostname: hostname.toLowerCase(), pathname, search, hash, href: full };
  };

  const isAllowedDownloadUrl = (rawHref) => {
    const clean = String(rawHref || '').trim();
    if (!clean || clean === '#' || clean.toLowerCase().startsWith('javascript:')) return true;
    try {
      const u = resolveUrl(clean, locHref);
      const scheme = (u.protocol || '').toLowerCase();
      if (scheme !== 'http:' && scheme !== 'https:') return false;
      const th = (u.hostname || '').toLowerCase();
      if (!th || isAdHost(th)) return false;
      if (sameFamily(th, locHost)) return true;
      const pLow = (u.pathname || '').toLowerCase();
      if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(th) && /^\/(?:d|dl|files|download)(?:\/|$)/.test(pLow)) {
        return true;
      }
      if (CDN_DOMAINS.some((d) => th === d || th.endsWith('.' + d))) return true;
      return false;
    } catch (_) {
      return false;
    }
  };

  const isVisible = (el) => {
    if (!el || (el.hasAttribute && el.hasAttribute('hidden'))) return false;
    let cur = el;
    while (cur && (cur.nodeType === 1 || cur._isElement)) {
      try {
        const st = window.getComputedStyle ? window.getComputedStyle(cur) : null;
        if (st && (st.display === 'none' || st.visibility === 'hidden' || parseFloat(st.opacity === '' || st.opacity === undefined ? '1' : st.opacity) === 0)) {
          return false;
        }
      } catch (_) {}
      cur = cur.parentElement;
    }
    return true;
  };

  const BANNED_SUBSTRINGS = [
    'premium', 'high speed', 'high-speed', 'upgrade', 'sign up', 'signup'
  ];
  const BANNED_TOKEN_RE = /(?:^|[^a-z0-9])(?:premium|fast|high[-_ ]?speed|turbo|vip|pro|upgrade|register|sign[-_ ]?up|vpn)(?:$|[^a-z0-9])|(?:fast|turbo|vip|pro|vpn)[-_ ]?(?:download|dl|speed|access|member|account|plan|btn|link)/i;

  const getElementLabel = (el) => {
    if (!el) return '';
    const tag = (el.tagName || '').toUpperCase();
    if (tag === 'INPUT') return String(el.value || el.getAttribute('value') || '').trim();
    return String(el.innerText || el.textContent || '').trim();
  };

  const isSafeFreeElement = (el) => {
    if (!el || !isVisible(el)) return false;
    const tag = (el.tagName || '').toUpperCase();
    if (tag === 'INPUT' && (el.getAttribute('type') || '').toLowerCase() === 'hidden') return false;
    if (el.disabled || (el.hasAttribute && el.hasAttribute('disabled')) || el.getAttribute('aria-disabled') === 'true') {
      return false;
    }
    const label = getElementLabel(el);
    const cls = String(el.className || el.getAttribute('class') || '');
    const id = String(el.id || el.getAttribute('id') || '');
    const rawHref = String(el.getAttribute('href') || el.getAttribute('hx-get') || el.getAttribute('formaction') || '').trim();
    let hrefInspect = rawHref;
    if (rawHref && !rawHref.startsWith('#') && !rawHref.toLowerCase().startsWith('javascript:')) {
      try {
        const u = resolveUrl(rawHref, locHref);
        const p = u.pathname || '/';
        const segs = p.split('/').filter(Boolean);
        let pathForInspect = p;
        if (segs.length >= 2) {
          const lastSeg = segs[segs.length - 1];
          if (/\.[a-z0-9]{1,8}$/i.test(lastSeg) && !/\.(?:html?|php|asp|aspx|jsp|cfm|cgi)$/i.test(lastSeg)) {
            pathForInspect = '/' + segs.slice(0, -1).join('/') + '/';
          }
        }
        const hostPrefix = sameFamily(u.hostname, locHost) ? '' : ((u.hostname || '') + ' ');
        hrefInspect = hostPrefix + pathForInspect + (u.search || '') + (u.hash || '');
      } catch (_) {}
    }
    const rawHay = (label + ' ' + cls + ' ' + id + ' ' + hrefInspect).replace(/([a-z])([A-Z])/g, '$1 $2');
    const hay = rawHay.toLowerCase();
    for (let i = 0; i < BANNED_SUBSTRINGS.length; i++) {
      if (hay.includes(BANNED_SUBSTRINGS[i])) return false;
    }
    if (BANNED_TOKEN_RE.test(hay)) return false;
    if (rawHref && !isAllowedDownloadUrl(rawHref)) return false;
    const form = el.closest ? el.closest('form') : null;
    if (form) {
      const action = String(form.getAttribute('action') || '').trim();
      if (action && !isAllowedDownloadUrl(action)) return false;
    }
    return true;
  };

  let sawAlreadyClicked = false;
  const tryClickElement = (el, step) => {
    if (!isSafeFreeElement(el)) return null;
    if (el.getAttribute('data-aether-clicked') === '1') {
      sawAlreadyClicked = true;
      return null;
    }
    el.setAttribute('data-aether-clicked', '1');
    window.__aetherLastClickedEl = el;
    if (window.__aetherCdpTrustedClick === true && typeof el.getBoundingClientRect === 'function' && typeof document.elementFromPoint === 'function') {
      try {
        if (typeof el.scrollIntoView === 'function') {
          el.scrollIntoView({ block: 'center', inline: 'center' });
        }
        const rect = el.getBoundingClientRect();
        const vw = window.innerWidth || (document.documentElement ? document.documentElement.clientWidth : 0) || 0;
        const vh = window.innerHeight || (document.documentElement ? document.documentElement.clientHeight : 0) || 0;
        if (rect && rect.width >= 2 && rect.height >= 2 && vw > 4 && vh > 4) {
          const cx = Math.max(1, Math.min(vw - 2, rect.left + rect.width / 2));
          const cy = Math.max(1, Math.min(vh - 2, rect.top + rect.height / 2));
          const hit = document.elementFromPoint(cx, cy);
          const hitTag = hit ? String(hit.tagName || '').toUpperCase() : '';
          if (hit && hitTag !== 'IFRAME' && (hit === el || (typeof el.contains === 'function' && el.contains(hit)))) {
            return JSON.stringify({ state: 'cdp_click', step: step, x: Math.round(cx), y: Math.round(cy), url: locHref });
          }
        }
      } catch (_) {}
    }
    el.click();
    return JSON.stringify({ state: 'clicked', step: step, url: locHref });
  };

  const tryClickSelectors = (selectors, step, extraPred) => {
    for (let s = 0; s < selectors.length; s++) {
      const list = document.querySelectorAll(selectors[s]);
      for (let i = 0; i < list.length; i++) {
        const el = list[i];
        if (extraPred && !extraPred(el)) continue;
        const res = tryClickElement(el, step);
        if (res) return res;
      }
    }
    return null;
  };

  const readCountdownSeconds = () => {
    const cdNodes = document.querySelectorAll('#countdown, .countdown, #countdown_str, .seconds, .w-seconds, #dlw, #timer, .timer, #wait_time, #wait');
    for (let i = 0; i < cdNodes.length; i++) {
      const node = cdNodes[i];
      if (!isVisible(node)) continue;
      const t = (node.innerText || node.textContent || '').trim();
      const m = t.match(/(\d{1,4})/);
      if (m) {
        const n = parseInt(m[1], 10);
        if (n > 0 && n <= 600) return n;
      }
    }
    return 0;
  };

  const isRapidgator = hostKey === 'rapidgator';
  const is1Fichier = hostKey === '1fichier';
  const isXfsHost = (
    hasXfsOp1 ||
    hasXfsOp2 ||
    !!document.querySelector('a#dl_link') ||
    [
      'dailyuploads', 'katfile', 'usersdrive', 'sendcm',
      'datanodes', 'uploady', 'clicknupload', 'ddownload', 'mexashare'
    ].includes(hostKey)
  );

  // 1. Rapidgator (rapidgator.net, rg.to)
  if (isRapidgator) {
    const rgFinal = tryClickSelectors(
      ['a.btn-download', 'a[href*="/download/"]'],
      'rg_final_download',
      (el) => {
        const h = (el.getAttribute('href') || '').toLowerCase();
        if (!h || h === '#') return false;
        return !/\/download\/(?:index|captcha|wait|free|slow|fast|premium|limit|error)/.test(h);
      }
    );
    if (rgFinal) return rgFinal;

    const rgSecs = readCountdownSeconds();
    if (rgSecs > 0) {
      return JSON.stringify({ state: 'countdown', seconds: rgSecs, host_key: hostKey });
    }

    const rgSlow = tryClickSelectors(['a.act-link.btn-free', '#slow-download', 'a.btn-free'], 'rg_slow_download');
    if (rgSlow) return rgSlow;

    const rgFreeRe = /^(slow|free|regular)\s*(speed\s*)?download$/i;
    const rgCands = document.querySelectorAll('a, button, input[type="button"], input[type="submit"]');
    for (let i = 0; i < rgCands.length; i++) {
      const el = rgCands[i];
      if (rgFreeRe.test(getElementLabel(el))) {
        const res = tryClickElement(el, 'rg_slow_label');
        if (res) return res;
      }
    }
  }

  // 2. XFileSharing (XFS) Family
  if (isXfsHost) {
    const xfsFinal = tryClickSelectors(
      ['a#dl_link', 'a.download-btn', 'a[href*="/d/"]'],
      'xfs_final_link',
      (el) => {
        const href = (el.getAttribute('href') || '').trim();
        return !!href && !href.startsWith('#');
      }
    );
    if (xfsFinal) return xfsFinal;

    if (hasXfsOp2) {
      const op2Input = document.querySelector('form input[name="op"][value="download2"], input[name="op"][value="download2"]');
      const op2Form = (op2Input && op2Input.closest) ? op2Input.closest('form') : document.querySelector('form');
      const dlBtn = document.querySelector('#downloadbtn, button#downloadbtn, input#downloadbtn') ||
        (op2Form ? op2Form.querySelector('button[type="submit"], input[type="submit"]') : null);
      const cdSecs = readCountdownSeconds();
      if (dlBtn && (dlBtn.disabled || (dlBtn.hasAttribute && dlBtn.hasAttribute('disabled')))) {
        return JSON.stringify({ state: 'countdown', seconds: cdSecs, host_key: hostKey });
      }
      if (cdSecs > 0 && (!dlBtn || !isVisible(dlBtn))) {
        return JSON.stringify({ state: 'countdown', seconds: cdSecs, host_key: hostKey });
      }
      if (dlBtn) {
        const res = tryClickElement(dlBtn, 'xfs_download2');
        if (res) return res;
      }
    }

    if (hasXfsOp1) {
      const xfsStep1 = tryClickSelectors(
        ['input[name="method_free"]', 'button[name="method_free"]', '#method_free'],
        'xfs_method_free'
      );
      if (xfsStep1) return xfsStep1;
    }
  }

  // 3. 1Fichier (1fichier.com)
  if (is1Fichier) {
    const f1Final = tryClickSelectors(['a.ok.btn-general', 'a[href*="1fichier.com/c"]'], '1fichier_final');
    if (f1Final) return f1Final;

    const f1Secs = readCountdownSeconds();
    const f1Submits = document.querySelectorAll('form.alc input[type="submit"], form.alc button[type="submit"], form input[type="submit"]');
    for (let i = 0; i < f1Submits.length; i++) {
      const el = f1Submits[i];
      const val = getElementLabel(el).toLowerCase();
      const inAlc = !!(el.closest && el.closest('form.alc'));
      if (inAlc || val.includes('access to download') || val === 'download') {
        if (el.disabled || (el.hasAttribute && el.hasAttribute('disabled'))) {
          return JSON.stringify({ state: 'countdown', seconds: f1Secs, host_key: hostKey });
        }
        const res = tryClickElement(el, '1fichier_submit');
        if (res) return res;
      }
    }
  }

  // 4. Workupload / Krakenfiles / Buzzheavier / Nitroflare / Turbobit
  if (hostKey === 'workupload') {
    const wu = tryClickSelectors(
      ['#download a[href*="/download/"]', 'a.btn-prio[href*="/download/"]', 'a[href*="/download/"]', 'a[href*="/start/"]'],
      'workupload_download'
    );
    if (wu) return wu;
  } else if (hostKey === 'krakenfiles') {
    const kf = tryClickSelectors(
      ['form#dl-form button[type="submit"]', 'button.dl-free', 'a.dl-free', '#dl-form .submit-btn'],
      'krakenfiles_download'
    );
    if (kf) return kf;
  } else if (hostKey === 'buzzheavier') {
    const bh = tryClickSelectors(
      ['a[hx-get*="/download"]', 'button[hx-get*="/download"]', 'a.link-button[href*="/download"]'],
      'buzzheavier_download'
    );
    if (bh) return bh;
  } else if (locHost.includes('nitroflare.com')) {
    const nfSecs = readCountdownSeconds();
    if (nfSecs > 0) return JSON.stringify({ state: 'countdown', seconds: nfSecs, host_key: 'nitroflare' });
    const nf = tryClickSelectors(
      ['#slow-download', 'button#slow-download', 'a#slow-download', 'a#download'],
      'nitroflare_free'
    );
    if (nf) return nf;
  } else if (locHost.includes('turbobit.net') || locHost.includes('hitfile.net')) {
    const tbSecs = readCountdownSeconds();
    if (tbSecs > 0) return JSON.stringify({ state: 'countdown', seconds: tbSecs, host_key: 'turbobit', url: locHref });
    const tb = tryClickSelectors(
      ['a#nopay-btn', 'a.nopay-btn', 'a[href*="/download/free/"]', 'a#download-file-link'],
      'turbobit_free'
    );
    if (tb) return tb;
  } else if (hostKey === 'mediafire') {
    const mf = tryClickSelectors(
      ['a#downloadButton', 'a.popsok[href*="download"]', '#download_link a.input'],
      'mediafire_download'
    );
    if (mf) return mf;
  } else if (locHost === 'drive.google.com' || locHost.endsWith('.drive.google.com') || locHost === 'drive.usercontent.google.com') {
    const gd = tryClickSelectors(
      ['form#download-form button[type="submit"]', 'form#download-form input[type="submit"]', 'a#uc-download-link'],
      'gdrive_confirm_download'
    );
    if (gd) return gd;
  }

  // 5. Generic Safe Free-Download & Countdown Fallback (strictly filtered by isSafeFreeElement)
  const genericSecs = readCountdownSeconds();
  if (genericSecs > 0) {
    return JSON.stringify({ state: 'countdown', seconds: genericSecs, host_key: hostKey, url: locHref });
  }
  const hasDedicatedHostRecipe = (
    isRapidgator ||
    isXfsHost ||
    is1Fichier ||
    hostKey === 'workupload' ||
    hostKey === 'krakenfiles' ||
    hostKey === 'buzzheavier' ||
    locHost.includes('nitroflare.com') ||
    locHost.includes('turbobit.net') ||
    locHost.includes('hitfile.net') ||
    hostKey === 'mediafire' ||
    locHost === 'drive.google.com' ||
    locHost.endsWith('.drive.google.com') ||
    locHost === 'drive.usercontent.google.com'
  );
  const isInsideSiteChrome = (el) => !!(
    el &&
    el.closest &&
    el.closest('nav, header, footer, aside, [role="navigation"], [role="banner"], [role="contentinfo"], [role="menubar"]')
  );
  const isPlaceholderAnchor = (el) => {
    if ((el.tagName || '').toUpperCase() !== 'A') return false;
    if (el.hasAttribute && (el.hasAttribute('onclick') || el.hasAttribute('hx-get'))) return false;
    const href = String(el.getAttribute('href') || '').trim().toLowerCase();
    return !href || href === '#' || href.startsWith('#') || href === 'javascript:void(0)' || href === 'javascript:;';
  };
  if (!hasDedicatedHostRecipe) {
    const genericPriority = tryClickSelectors(
      [
        'a[hx-get*="/download"], button[hx-get*="/download"]',
        'a#downloadButton, button#downloadButton, a#download-btn, button#download-btn, a#dl-btn, button#dl-btn, a#uc-download-link',
        'a[download]',
        'form#download-form button[type="submit"], form#download-form input[type="submit"]'
      ],
      'generic_priority_download',
      (el) => !isInsideSiteChrome(el) && !isPlaceholderAnchor(el)
    );
    if (genericPriority) return genericPriority;

    const genericSafeLabels = new Set([
      'download',
      'download now',
      'download file',
      'free download',
      'slow download',
      'slow speed download',
      'regular download',
      'direct download',
      'download anyway',
      'continue to download',
      'start download'
    ]);
    const genericSafeSizeRe = /^(?:free\s+|direct\s+)?download(?:\s+(?:now|file|anyway))?\s*\([\d.,]+\s*[kmgtp]?i?b\)$/i;
    const genericCands = document.querySelectorAll('a, button, input[type="button"], input[type="submit"]');
    for (let i = 0; i < genericCands.length; i++) {
      const el = genericCands[i];
      if (isInsideSiteChrome(el) || isPlaceholderAnchor(el)) continue;
      const normLbl = getElementLabel(el).replace(/\s+/g, ' ').trim().toLowerCase();
      if (!genericSafeLabels.has(normLbl) && !genericSafeSizeRe.test(normLbl)) continue;
      const res = tryClickElement(el, 'generic_label_download');
      if (res) return res;
    }
  }

  if (sawAlreadyClicked) {
    return JSON.stringify({ state: 'already_clicked', reason: 'waiting_for_step', url: locHref });
  }
  return JSON.stringify({ state: 'idle', reason: 'no_matching_step', url: locHref });
})();
"""

HIDDEN_PROBE_JS = """
(() => {
  const gateSelector = [
    'iframe[src*="challenges.cloudflare.com"]',
    'iframe[src*="turnstile"]',
    'iframe[src*="hcaptcha"]',
    'iframe[src*="recaptcha"]',
    'iframe[src*="arkoselabs"]',
    'iframe[src*="funcaptcha"]',
    'iframe[src*="geetest"]',
    'iframe[src*="friendlycaptcha"]',
    '.cf-turnstile',
    '#turnstile-wrapper',
    '.h-captcha',
    '.g-recaptcha',
    '.frc-captcha',
    'altcha-widget',
    '#cf-challenge-running',
    '#challenge-running',
    '#challenge-stage',
    '.captcha_code',
    'input[name="cf-turnstile-response"]',
    '[id^="cf-chl-widget-"]',
    'input[type="password"]'
  ].join(',');
  if (document.querySelector(gateSelector)) {
    return JSON.stringify({ state: 'human_gate', reason: 'human_verification' });
  }
  try {
    if (document.querySelector('img[src*="captcha" i], input[name*="captcha" i]')) {
      return JSON.stringify({ state: 'human_gate', reason: 'human_verification' });
    }
  } catch (_) {}
  const imgs = document.querySelectorAll('img');
  for (let i = 0; i < imgs.length; i++) {
    const im = imgs[i];
    const meta = (
      (im.getAttribute('src') || '') + ' ' +
      (im.getAttribute('id') || '') + ' ' +
      (im.getAttribute('class') || '') + ' ' +
      (im.getAttribute('alt') || '')
    ).toLowerCase();
    if (meta.includes('captcha') || meta.includes('securimage')) {
      return JSON.stringify({ state: 'human_gate', reason: 'human_verification' });
    }
  }
  const inputs = document.querySelectorAll('input');
  for (let i = 0; i < inputs.length; i++) {
    const inp = inputs[i];
    const tp = (inp.getAttribute('type') || inp.type || '').toLowerCase();
    if (tp === 'password') {
      return JSON.stringify({ state: 'human_gate', reason: 'human_verification' });
    }
    const nm = (inp.getAttribute('name') || '').toLowerCase();
    const meta = (
      nm + ' ' +
      (inp.getAttribute('id') || '') + ' ' +
      (inp.getAttribute('class') || '') + ' ' +
      (inp.getAttribute('placeholder') || '')
    ).toLowerCase();
    if (meta.includes('captcha') || (tp !== 'hidden' && nm === 'code')) {
      return JSON.stringify({ state: 'human_gate', reason: 'human_verification' });
    }
  }
  const txt = ((document.title || '') + '\\n' + (document.body ? (document.body.innerText || '') : '').slice(0, 8000)).toLowerCase();
  const gatePhrases = [
    'verify you are human',
    'are you a human',
    'checking your browser',
    'just a moment',
    'complete the captcha',
    'security check',
    'solve the captcha',
    'enter the captcha',
    'too many users have viewed',
    'download quota exceeded',
    'sign in with google',
    'you need access'
  ];
  for (const phrase of gatePhrases) {
    if (txt.includes(phrase)) {
      return JSON.stringify({ state: 'human_gate', reason: 'human_verification' });
    }
  }
  if (window.__aetherAutoClicked) {
    return JSON.stringify({ state: 'already_clicked', reason: 'waiting_for_download' });
  }
  const isVisible = (el) => {
    if (!el || el.hasAttribute('hidden')) return false;
    let cur = el;
    while (cur && cur.nodeType === 1) {
      const style = window.getComputedStyle(cur);
      if (!style || style.display === 'none' || style.visibility === 'hidden' || Number(style.opacity || '1') === 0) {
        return false;
      }
      cur = cur.parentElement;
    }
    return true;
  };
  const sameSite = (el) => {
    if (!el || el.tagName !== 'A') return true;
    const href = (el.getAttribute('href') || '').trim();
    if (!href || href.startsWith('#') || href.startsWith('javascript:')) return true;
    try {
      const u = new URL(href, window.location.href);
      const a = (u.hostname || '').toLowerCase();
      const b = (window.location.hostname || '').toLowerCase();
      if (!a || !b || a === b) return true;
      const tailA = a.split('.').slice(-2).join('.');
      const tailB = b.split('.').slice(-2).join('.');
      return tailA === tailB;
    } catch (_) {
      return false;
    }
  };
  const isSafeHiddenClick = (el) => {
    if (!el || el.disabled || (el.hasAttribute && el.hasAttribute('disabled')) || el.getAttribute('aria-disabled') === 'true') {
      return false;
    }
    const hay = ((el.innerText || el.textContent || el.value || '') + ' ' + (el.className || '') + ' ' + (el.id || '') + ' ' + (el.getAttribute('href') || '')).toLowerCase();
    if (/(?:^|[^a-z0-9])(?:premium|upgrade|register|sign[-_ ]?up|vip)(?:$|[^a-z0-9])/.test(hay)) return false;
    return isVisible(el) && sameSite(el);
  };
  const prioritySelectors = [
    'a[hx-get*="/download"], button[hx-get*="/download"]',
    'a#download-btn, a#downloadButton, button#download-btn, button#downloadButton, a.download-btn, a[download], a#uc-download-link',
    'form#download-form button[type="submit"], form#download-form input[type="submit"]'
  ];
  for (const sel of prioritySelectors) {
    const nodes = document.querySelectorAll(sel);
    for (const el of nodes) {
      if (isSafeHiddenClick(el)) {
        window.__aetherAutoClicked = true;
        el.click();
        return JSON.stringify({ state: 'clicked', reason: 'auto_clicked_download' });
      }
    }
  }
  const labels = new Set(['download', 'download now', 'download file', 'direct download', 'download anyway']);
  const candidates = document.querySelectorAll('a, button, input[type="button"], input[type="submit"]');
  for (const el of candidates) {
    const rawLabel = (el.tagName === 'INPUT' ? (el.value || '') : (el.innerText || el.textContent || '')).trim().toLowerCase();
    if (labels.has(rawLabel) && isSafeHiddenClick(el)) {
      window.__aetherAutoClicked = true;
      el.click();
      return JSON.stringify({ state: 'clicked', reason: 'auto_clicked_download' });
    }
  }
  return JSON.stringify({ state: 'no_button', reason: 'no_download_button' });
})();
"""


def classify_hidden_probe_action(raw_json: str) -> str:
    """Map hidden DOM probe result JSON into 'reveal', 'wait_download', or 'retry_or_reveal'."""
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


def _session_dirs() -> tuple[str, str]:
    data_dir = data_home() / "aether-dl" / "web-session"
    cache_base = Path(os.environ.get("XDG_CACHE_HOME") or (Path.home() / ".cache")) / "aether-dl" / "web-session"
    data_dir.mkdir(parents=True, exist_ok=True)
    cache_base.mkdir(parents=True, exist_ok=True)
    for d in (data_dir, cache_base):
        try:
            d.chmod(0o700)
        except OSError:
            pass
    return str(data_dir), str(cache_base)


class AetherCaptureWindow:
    """Floating GTK4 + WebKitGTK 6.0 window for interactive host verification & capture."""

    def __init__(
        self,
        parent: Any,
        session: Any,
        on_close: Any,
        on_load_finished: Any = None,
        on_unwrapped_url: Any = None,
        on_manual_navigate: Any = None,
    ) -> None:
        self._on_close = on_close
        self._on_load_finished = on_load_finished
        self._on_unwrapped_url = on_unwrapped_url
        self._on_manual_navigate = on_manual_navigate
        self._unwrap_mode = False
        self.win = Gtk.Window(
            title="AetherDL — Verify & Capture Download",
            transient_for=parent,
            modal=False,
        )
        self.win.set_default_size(980, 700)
        self.win.connect("close-request", self._handle_close_request)

        header = Gtk.HeaderBar()
        self.win.set_titlebar(header)

        nav_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=4)
        self.btn_back = Gtk.Button.new_from_icon_name("go-previous-symbolic")
        self.btn_back.set_tooltip_text("Back")
        self.btn_fwd = Gtk.Button.new_from_icon_name("go-next-symbolic")
        self.btn_fwd.set_tooltip_text("Forward")
        self.btn_reload = Gtk.Button.new_from_icon_name("view-refresh-symbolic")
        self.btn_reload.set_tooltip_text("Reload page")
        nav_box.append(self.btn_back)
        nav_box.append(self.btn_fwd)
        nav_box.append(self.btn_reload)
        header.pack_start(nav_box)

        self.url_entry = Gtk.Entry()
        self.url_entry.set_hexpand(True)
        self.url_entry.set_placeholder_text("Enter URL to verify or capture downloads…")
        header.set_title_widget(self.url_entry)

        self.btn_open_ext = Gtk.Button.new_from_icon_name("web-browser-symbolic")
        self.btn_open_ext.set_tooltip_text("Open current page in your default desktop browser")
        header.pack_end(self.btn_open_ext)

        root_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)

        banner = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        banner.set_margin_start(12)
        banner.set_margin_end(12)
        banner.set_margin_top(8)
        banner.set_margin_bottom(8)
        self.banner_lbl = Gtk.Label(
            label="Ad & popup blocker active • Complete any human check and click Download — AetherDL captures the file and reuses your session automatically."
        )
        self.banner_lbl.set_wrap(True)
        self.banner_lbl.set_xalign(0.0)
        self.banner_lbl.set_hexpand(True)
        banner.append(self.banner_lbl)
        self.blocked_lbl = Gtk.Label(label="")
        self.blocked_lbl.set_visible(False)
        banner.append(self.blocked_lbl)
        root_box.append(banner)

        self.progress_bar = Gtk.ProgressBar()
        self.progress_bar.set_visible(False)
        root_box.append(self.progress_bar)

        self._origin_url = ""
        self._blocked_ads = 0

        settings = WebKit.Settings()
        # Keep WebKitGTK's authentic native UA so Cloudflare Turnstile does not detect a Chrome UA on WebKit
        self._effective_user_agent = str(settings.get_user_agent() or USER_AGENT)
        settings.set_javascript_can_open_windows_automatically(False)
        settings.set_enable_developer_extras(False)

        ucm = WebKit.UserContentManager()
        try:
            ucm.add_style_sheet(
                WebKit.UserStyleSheet(
                    CMP_HIDE_CSS,
                    WebKit.UserContentInjectedFrames.TOP_FRAME,
                    WebKit.UserStyleLevel.USER,
                    None,
                    None,
                )
            )
            ucm.add_script(
                WebKit.UserScript(
                    CMP_AUTO_REJECT_JS,
                    WebKit.UserContentInjectedFrames.TOP_FRAME,
                    WebKit.UserScriptInjectionTime.END,
                    None,
                    None,
                )
            )
            ucm.add_script(
                WebKit.UserScript(
                    ANTI_OVERLAY_POPUP_GUARD_JS,
                    WebKit.UserContentInjectedFrames.TOP_FRAME,
                    WebKit.UserScriptInjectionTime.START,
                    None,
                    None,
                )
            )
            filter_dir = Path(_session_dirs()[1]) / "filters"
            filter_dir.mkdir(parents=True, exist_ok=True)
            store = WebKit.UserContentFilterStore.new(str(filter_dir))
            rules_bytes = GLib.Bytes.new(CONTENT_BLOCKER_RULES_JSON.encode("utf-8"))

            def _on_filter_saved(st: Any, res: Any) -> None:
                try:
                    flt = st.save_finish(res)
                    if flt is not None:
                        ucm.add_filter(flt)
                except Exception:
                    pass

            store.save("aether_adblock_v1", rules_bytes, None, _on_filter_saved)
        except Exception:
            pass

        self.webview = WebKit.WebView(
            network_session=session,
            settings=settings,
            user_content_manager=ucm,
        )
        self.webview.set_vexpand(True)
        self.webview.set_hexpand(True)
        root_box.append(self.webview)
        self.win.set_child(root_box)

        self.btn_back.connect("clicked", lambda *_: self.webview.go_back())
        self.btn_fwd.connect("clicked", lambda *_: self.webview.go_forward())
        self.btn_reload.connect("clicked", lambda *_: self.webview.reload())
        self.btn_open_ext.connect("clicked", lambda *_: self._open_in_external_browser())
        self.url_entry.connect("activate", self._on_manual_url_activate)
        self.webview.connect("notify::uri", self._on_uri_changed)
        self.webview.connect("notify::estimated-load-progress", self._on_progress_changed)
        self.webview.connect("create", self._on_create_popup)
        self.webview.connect("decide-policy", self._on_decide_policy)
        self.webview.connect("load-changed", self._on_load_changed)

    def _on_manual_url_activate(self, entry: Any) -> None:
        raw = str(entry.get_text() or "").strip()
        if not raw:
            return
        clean = raw if ("://" in raw or raw.startswith(("about:", "data:", "blob:"))) else f"https://{raw}"
        is_unwrap = is_ad_shortener_host(clean)
        if self._on_manual_navigate is not None:
            try:
                self._on_manual_navigate(clean)
            except Exception:
                pass
        self.load_url(clean, unwrap_mode=is_unwrap)

    def _on_uri_changed(self, wv: Any, _pspec: Any) -> None:
        uri = wv.get_uri() or ""
        if uri and uri != self.url_entry.get_text():
            self.url_entry.set_text(uri)
        self.btn_back.set_sensitive(bool(wv.can_go_back()))
        self.btn_fwd.set_sensitive(bool(wv.can_go_forward()))
        if (
            self._unwrap_mode
            and uri
            and not uri.startswith(("about:", "data:", "blob:"))
            and not is_known_ad_url(uri)
            and not is_ad_shortener_host(uri)
            and (is_file_host(uri) or is_media_host(uri) or is_direct_extension(uri) or uri.lower().startswith("magnet:"))
        ):
            self._unwrap_mode = False
            if self._on_unwrapped_url is not None:
                try:
                    self._on_unwrapped_url(uri)
                except Exception:
                    pass

    def _on_progress_changed(self, wv: Any, _pspec: Any) -> None:
        prog = float(wv.get_estimated_load_progress() or 0.0)
        if 0.0 < prog < 1.0:
            self.progress_bar.set_fraction(prog)
            self.progress_bar.set_visible(True)
        else:
            self.progress_bar.set_visible(False)

    def _note_blocked_ad(self) -> None:
        self._blocked_ads += 1
        n = self._blocked_ads
        self.blocked_lbl.set_text(f"Blocked {n} ad popup" + ("" if n == 1 else "s"))
        self.blocked_lbl.set_visible(True)

    def _on_create_popup(self, _wv: Any, nav_action: Any) -> Any:
        # Allow same-site / verification / unwrap / CDN download popups inside this capture view; drop ad popups
        try:
            req = nav_action.get_request()
            uri = req.get_uri() if req else ""
            base = self._origin_url or self.current_uri()
            allow_cdn = bool(
                uri
                and not is_known_ad_url(uri)
                and (is_preintercept_download_url(uri, base) or is_direct_extension(uri))
            )
            allow_unwrap_popup = bool(
                self._unwrap_mode
                and (
                    is_file_host(uri)
                    or is_media_host(uri)
                    or is_direct_extension(uri)
                    or uri.lower().startswith("magnet:")
                )
            )
            if uri and uri.lower().startswith("magnet:"):
                self._unwrap_mode = False
                if self._on_unwrapped_url is not None:
                    try:
                        self._on_unwrapped_url(uri)
                    except Exception:
                        pass
                return None
            if uri and not is_known_ad_url(uri) and (
                allow_unwrap_popup or allow_cdn or is_allowed_capture_navigation(uri, base)
            ):
                self.webview.load_uri(uri)
            elif uri:
                self._note_blocked_ad()
        except Exception:
            pass
        return None

    def _on_decide_policy(self, _wv: Any, decision: Any, decision_type: Any) -> bool:
        try:
            if decision_type == WebKit.PolicyDecisionType.NAVIGATION_ACTION:
                nav_action = decision.get_navigation_action()
                nav_type = nav_action.get_navigation_type() if nav_action else None
                req = nav_action.get_request() if nav_action else None
                uri = req.get_uri() if req else ""
                if uri and uri.lower().startswith("magnet:"):
                    decision.ignore()
                    self._unwrap_mode = False
                    if self._on_unwrapped_url is not None:
                        try:
                            self._on_unwrapped_url(uri)
                        except Exception:
                            pass
                    return True
                if uri and nav_type == WebKit.NavigationType.OTHER and is_known_ad_url(uri):
                    decision.ignore()
                    self._note_blocked_ad()
                    return True
            elif decision_type == WebKit.PolicyDecisionType.RESPONSE:
                resp = decision.get_response()
                uri = resp.get_uri() if resp else ""
                mime = str(resp.get_mime_type() or "").lower() if resp else ""
                status = int(resp.get_status_code() or 0) if resp and hasattr(resp, "get_status_code") else 0
                hdrs = resp.get_http_headers() if resp else None
                cdisp = ""
                if hdrs is not None and hasattr(hdrs, "get_one"):
                    cdisp = str(hdrs.get_one("Content-Disposition") or "").lower()
                ok_status = status == 0 or (200 <= status < 400)
                if ok_status and ("attachment" in cdisp or (not decision.is_mime_type_supported() and uri)):
                    decision.download()
                    return True
                base = self._origin_url or self.current_uri()
                if (
                    decision.is_main_frame_main_resource()
                    and "html" in mime
                    and uri
                    and not self._unwrap_mode
                    and not is_allowed_capture_navigation(uri, base)
                ):
                    decision.ignore()
                    self._note_blocked_ad()
                    return True
        except Exception:
            pass
        return False

    def _handle_close_request(self, *_args: object) -> bool:
        self._on_close()
        return False

    def load_url(self, url: str, *, unwrap_mode: bool = False) -> None:
        clean = url.strip()
        if clean and "://" not in clean and not clean.startswith(("about:", "data:", "blob:")):
            clean = "https://" + clean
        if clean:
            self._origin_url = clean
            self._unwrap_mode = bool(unwrap_mode)
            self._blocked_ads = 0
            self.blocked_lbl.set_visible(False)
            if self._unwrap_mode:
                self.banner_lbl.set_text(
                    "Ad & popup blocker active • Click through the redirect page(s) — AetherDL will automatically capture the final download link."
                )
            else:
                self.banner_lbl.set_text(
                    "Ad & popup blocker active • Complete any human check and click Download — AetherDL captures the file and reuses your session automatically."
                )
            self.url_entry.set_text(clean)
            self.webview.load_uri(clean)

    def _on_load_changed(self, _wv: Any, load_event: Any) -> None:
        if load_event == WebKit.LoadEvent.FINISHED and self._on_load_finished is not None:
            try:
                self._on_load_finished()
            except Exception:
                pass

    def run_hidden_probe(self, on_result: Any) -> None:
        def _done(wv: Any, res: Any) -> None:
            raw = ""
            try:
                val = wv.evaluate_javascript_finish(res)
                if val is not None:
                    raw = str(val.to_string() or "")
            except Exception:
                raw = ""
            on_result(raw)

        try:
            self.webview.evaluate_javascript(HIDDEN_PROBE_JS, -1, None, None, None, _done)
        except Exception:
            on_result("")

    def run_flow_probe(self, on_result: Any) -> None:
        def _done(wv: Any, res: Any) -> None:
            raw = ""
            try:
                val = wv.evaluate_javascript_finish(res)
                if val is not None:
                    raw = str(val.to_string() or "")
            except Exception:
                raw = ""
            on_result(raw)

        try:
            self.webview.evaluate_javascript(FLOW_ASSISTANT_PROBE_JS, -1, None, None, None, _done)
        except Exception:
            on_result("")

    def set_banner_text(self, text: str) -> None:
        try:
            if hasattr(self, "banner_lbl") and self.banner_lbl is not None:
                self.banner_lbl.set_text(text)
        except Exception:
            pass

    def present(self) -> None:
        self.win.present()

    def is_visible(self) -> bool:
        return bool(self.win.get_visible())

    def current_uri(self) -> str:
        return str(self.webview.get_uri() or self.url_entry.get_text() or "")

    def effective_user_agent(self) -> str:
        return self._effective_user_agent or USER_AGENT

    def _open_in_external_browser(self) -> None:
        uri = self.current_uri()
        if not uri or not uri.lower().startswith(("http://", "https://")):
            return
        if sys.platform == "win32":
            startfile = getattr(os, "startfile", None)
            if callable(startfile):
                try:
                    startfile(uri)
                    return
                except OSError:
                    pass
            try:
                webbrowser.open(uri)
            except Exception:
                pass
            return
        opener = shutil.which("xdg-open") or shutil.which("gio")
        if not opener:
            return
        cmd = [opener, "open", uri] if Path(opener).name == "gio" else [opener, uri]
        try:
            subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        except Exception:
            pass

    def close(self) -> None:
        try:
            self.win.close()
        except Exception:
            pass


def _safe_rmtree(path: Path | str, *, retries: int = 6, delay: float = 0.04) -> None:
    """Remove a temp browser profile/staging tree, clearing read-only bits and retrying brief Windows file locks."""
    target = Path(path)

    def _clear_readonly(func: Callable[..., Any], failed_path: str, _exc: Any) -> None:
        try:
            os.chmod(failed_path, stat.S_IWRITE | stat.S_IREAD)
            func(failed_path)
        except OSError:
            pass

    attempts = max(1, int(retries))
    for attempt in range(attempts):
        if not target.exists() and not target.is_symlink():
            return
        try:
            if sys.version_info >= (3, 12):
                shutil.rmtree(target, onexc=_clear_readonly)
            else:
                shutil.rmtree(target, onerror=_clear_readonly)
            return
        except FileNotFoundError:
            return
        except (PermissionError, OSError):
            if attempt + 1 < attempts:
                time.sleep(delay)
            else:
                shutil.rmtree(target, ignore_errors=True)


class _CdpWebSocket:
    """Minimal stdlib RFC 6455 WebSocket client for Chrome DevTools Protocol."""

    def __init__(self, ws_url: str, on_event: Any = None, on_disconnect: Any = None, timeout: float = 5.0) -> None:
        parsed = urlparse(ws_url)
        if not parsed.hostname or not parsed.port:
            raise ValueError(f"Invalid CDP WebSocket URL: {ws_url}")
        raw_host = parsed.hostname.strip("[]")
        connect_host = "127.0.0.1" if raw_host.lower() in ("localhost", "::1") else raw_host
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
            hdr, rest = buf.split(b"\r\n\r\n", 1)
            status_line = hdr.split(b"\r\n", 1)[0]
            if b" 101 " not in status_line:
                raise ConnectionError(f"Unexpected CDP handshake response: {status_line.decode('utf-8', 'ignore')}")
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
                    if not fin:
                        continue
                    raw_text = b"".join(fragments).decode("utf-8", errors="replace")
                    fragments.clear()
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
                            self._on_event(str(data["method"]), data.get("params") or {})
                        except Exception:
                            pass
        except Exception:
            pass
        finally:
            self._closed = True
            with self._pending_lock:
                for _cid, (ev, holder) in list(self._pending.items()):
                    holder["error"] = {"message": "CDP socket disconnected"}
                    ev.set()
                self._pending.clear()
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
    sub = "cdp-profile" if sys.platform == "win32" else "chromium-capture"
    root = data_home() / "aether-dl" / sub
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


def _signal_process_group(proc: Any, sig: int) -> bool:
    """Signal the whole process group of a start_new_session=True child; False if unsupported."""
    if os.name == "nt" or sys.platform == "win32" or not hasattr(os, "killpg"):
        return False
    pid = getattr(proc, "pid", None)
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    try:
        os.killpg(pid, sig)
        return True
    except ProcessLookupError:
        return True
    except OSError:
        return False


def _terminate_process_tree(proc: Any, *, term_timeout: float = 2.0, kill_timeout: float = 1.0) -> None:
    """Terminate a capture browser launcher AND every process in its process tree / session group.

    On Windows (`nt` / `win32`), uses `taskkill /F /T /PID <pid>` with `CREATE_NO_WINDOW`.
    On POSIX, signals the process group so snap / shell / flatpak wrappers never orphan Chromium.
    """
    if proc is None:
        return
    try:
        alive = proc.poll() is None
    except Exception:
        alive = False
    if not alive:
        return
    if os.name == "nt" or sys.platform == "win32":
        pid = getattr(proc, "pid", None)
        if isinstance(pid, int) and not isinstance(pid, bool) and pid > 0:
            try:
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(pid)],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=max(1.0, term_timeout + kill_timeout),
                    creationflags=_CREATE_NO_WINDOW,
                    check=False,
                )
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        else:
            try:
                proc.terminate()
            except Exception:
                pass
        try:
            proc.wait(timeout=kill_timeout)
        except Exception:
            pass
        return
    sig_term = getattr(signal, "SIGTERM", 15)
    sig_kill = getattr(signal, "SIGKILL", getattr(signal, "SIGTERM", 9))
    if not _signal_process_group(proc, sig_term):
        try:
            proc.terminate()
        except Exception:
            pass
    try:
        proc.wait(timeout=term_timeout)
    except Exception:
        if not _signal_process_group(proc, sig_kill):
            try:
                proc.kill()
            except Exception:
                pass
        try:
            proc.wait(timeout=kill_timeout)
        except Exception:
            pass
    # Wrapper leader exited; sweep any forked group members that outlived it (ESRCH-safe).
    _signal_process_group(proc, sig_kill)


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


class ChromiumCaptureManager:
    """Persistent real Chromium --app capture browser with Chrome DevTools download interception."""

    def __init__(self, bridge: "Bridge", on_unwrapped_url: Any = None, extra_args: list[str] | None = None) -> None:
        self.bridge = bridge
        self._on_unwrapped_url = on_unwrapped_url
        self._extra_args = list(extra_args or [])
        self._lock = threading.RLock()
        self._launch_lock = threading.Lock()
        self._proc: subprocess.Popen[Any] | None = None
        self._ws: _CdpWebSocket | None = None
        self._cdp_port = 0
        self._user_agent = USER_AGENT
        self._browser_short_name = "Chrome"
        self._primary_target_id = ""
        self._primary_session_id = ""
        self._current_url = ""
        self._unwrap_mode = False
        self._skip_preintercept = False
        self._preintercept_claimed = False
        self._allowed_page_targets: set[str] = set()
        self._allowed_target_sessions: dict[str, str] = {}
        self._visited_primary_targets: set[str] = set()
        self._configured_targets: set[str] = set()
        self._ephemeral_profile_dir: Path | None = None
        self._recent_requests: dict[str, tuple[str, str]] = {}
        self._context: dict[str, str] = {}
        self._session_seq = 0
        self._live_downloads: dict[str, dict[str, Any]] = {}
        self._staging_dir = _chromium_capture_root() / "staging"
        self._active_proxy_sig: tuple[str, str, str] = ("", "", "")
        self._proxy_auth: tuple[str, str] = ("", "")
        self._proxy_auth_attempted: dict[str, bool] = {}
        self._window_minimized = False
        self._window_hidden = False
        self._human_gate_notified_seq = -1
        self._cooldown_notified_seq = -1
        self._countdown_last_val: int | None = None
        self._countdown_same_ticks = 0
        self._countdown_stall_revealed_seq = -1
        self._stuck_ticks = 0
        self._blank_ticks = 0
        self._stuck_revealed_seq = -1
        self._last_observed_url = ""
        self._flow_stop_event = threading.Event()
        self._shut_down = False

    def shutdown(self) -> None:
        """Permanently stop this manager (app exit / in-app restart): abort launches and kill Chromium."""
        with self._lock:
            self._shut_down = True
            self._flow_stop_event.set()
        try:
            self.close_window(force=True)
        except Exception:
            pass
        # Defensive: close_window bails out on session/ws mismatches; never leave a browser behind.
        self._terminate_proc()

    def is_running(self) -> bool:
        with self._lock:
            return (
                self._proc is not None
                and self._proc.poll() is None
                and self._ws is not None
                and not self._ws._closed
            )

    def has_active_stream(self) -> bool:
        with self._lock:
            return any(
                st.get("handoff_mode") in ("browser", "probing") and not st.get("cancelled")
                for st in self._live_downloads.values()
            )

    def _resolve_proxy_manager(self, proxy_manager: Any = None) -> Any:
        return (
            proxy_manager
            or getattr(self, "_proxy_mgr", None)
            or getattr(self.bridge, "_proxy_mgr", None)
            or getattr(self.bridge, "proxy_manager", None)
            or getattr(getattr(self.bridge, "downloader", None), "proxies", None)
            or getattr(getattr(self.bridge, "downloader", None), "proxy_manager", None)
        )

    def would_conflict_active_stream(
        self,
        route_spec: Any = None,
        *,
        proxy_manager: Any = None,
        chromium_proxy_endpoint: tuple[str, str, str] | None = None,
    ) -> bool:
        eff_pm = self._resolve_proxy_manager(proxy_manager)
        desired_sig = _resolve_chromium_proxy_endpoint(
            route_spec,
            proxy_manager=eff_pm,
            chromium_proxy_endpoint=chromium_proxy_endpoint,
        )
        with self._lock:
            return bool(
                self.is_running()
                and desired_sig != self._active_proxy_sig
                and self.has_active_stream()
            )

    def _build_chromium_launch_args(
        self,
        launch_profile: Path,
        cdp_port: int,
        proxy_server_arg: str = "",
        *,
        hidden: bool = False,
    ) -> list[str]:
        proxy_args: list[str] = []
        if proxy_server_arg:
            proxy_args = [
                f"--proxy-server={proxy_server_arg}",
                "--proxy-bypass-list=<-loopback>",
            ]
        pos_args = ["--window-position=-2400,-2400"] if hidden else []
        return [
            f"--user-data-dir={launch_profile}",
            f"--remote-debugging-port={cdp_port}",
            "--remote-debugging-address=127.0.0.1",
            "--no-first-run",
            "--no-default-browser-check",
            "--no-service-autorun",
            "--password-store=basic",
            "--disable-background-timer-throttling",
            "--disable-backgrounding-occluded-windows",
            "--disable-renderer-backgrounding",
            "--disable-features=CalculateNativeWinOcclusion,IntensiveWakeUpThrottling,Translate,msEdgeSidebarV2,msEdgeWelcomePage,msImplicitSignin",
            "--window-size=1040,760",
            *pos_args,
            *proxy_args,
            *self._extra_args,
            "--app=about:blank",
        ]

    def _terminate_proc(self, expected_ws: _CdpWebSocket | None = None) -> None:
        with self._lock:
            if expected_ws is not None and self._ws is not expected_ws:
                return
            self._flow_stop_event.set()
            ws = self._ws
            proc = self._proc
            ephemeral = self._ephemeral_profile_dir
            self._ws = None
            self._proc = None
            self._ephemeral_profile_dir = None
            self._primary_target_id = ""
            self._primary_session_id = ""
            self._allowed_page_targets.clear()
            self._allowed_target_sessions.clear()
            self._visited_primary_targets.clear()
            self._configured_targets.clear()
            self._active_proxy_sig = ("", "", "")
            self._proxy_auth = ("", "")
            self._proxy_auth_attempted.clear()
            self._window_minimized = False
            self._window_hidden = False
        if ws is not None:
            ws.close()
        if proc is not None:
            _terminate_process_tree(proc)
        if ephemeral is not None:
            _safe_rmtree(ephemeral)

    @staticmethod
    def _is_chromium_profile_live(profile_dir: Path) -> bool:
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

    def _prune_stale_staging(self, staging_dir: Path) -> None:
        """Delete orphaned staging files (> 1h old) and dead ephemeral profile-session-* dirs."""
        try:
            with self._lock:
                active_names = {
                    Path(st["part_path"]).name
                    for st in self._live_downloads.values()
                    if st.get("part_path")
                }
                live_ephemeral = self._ephemeral_profile_dir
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
                if not ep.is_dir():
                    continue
                if live_ephemeral is not None and ep == live_ephemeral:
                    continue
                if not self._is_chromium_profile_live(ep):
                    _safe_rmtree(ep)
        except OSError:
            pass

    def open_url(
        self,
        url: str,
        browser_spec: dict[str, Any],
        *,
        save_dir: str = "",
        grabbed_id: str = "",
        replace_download_id: str = "",
        hidden_first: bool = False,
        unwrap_mode: bool = False,
        skip_preintercept: bool = False,
        route_spec: Any = None,
        proxy_manager: Any = None,
        chromium_proxy_endpoint: tuple[str, str, str] | None = None,
    ) -> None:
        clean = url.strip()
        if clean and "://" not in clean and not clean.startswith(("about:", "data:", "blob:")):
            clean = "https://" + clean
        if not clean:
            raise ValueError("Empty URL")

        eff_hidden = bool(
            hidden_first
            and not unwrap_mode
            and self._is_auto_advance_enabled()
            and should_use_hidden_first(clean)
        )
        eff_pm = self._resolve_proxy_manager(proxy_manager)
        route_meta = _extract_route_meta(route_spec)
        desired_sig = _resolve_chromium_proxy_endpoint(
            route_spec,
            proxy_manager=eff_pm,
            chromium_proxy_endpoint=chromium_proxy_endpoint,
        )
        proxy_server_arg, auth_user, auth_pass = desired_sig

        with self._launch_lock:
            if self._shut_down:
                raise RuntimeError("Capture browser manager is shut down")
            if self.is_running() and desired_sig != self._active_proxy_sig:
                if self.has_active_stream():
                    raise ChromiumProxyBusyError(
                        "Active Chromium download stream in progress on another proxy route"
                    )
                self._export_cookies()
                self._terminate_proc()

            root = _chromium_capture_root()
            bid = re.sub(r"[^a-z0-9_-]+", "", str(browser_spec.get("id") or "").lower())
            prof_sub = f"profile-{bid}" if (bid and bid != "chrome") else "profile"
            profile_dir = root / prof_sub
            profile_dir.mkdir(parents=True, exist_ok=True)
            staging_dir = root / "staging"
            self._prune_stale_staging(staging_dir)
            with self._lock:
                self._flow_stop_event.set()
                self._flow_stop_event = threading.Event()
                flow_stop = self._flow_stop_event
                self._staging_dir = staging_dir
                self._browser_short_name = str(browser_spec.get("short_name") or "Chrome")
                self._context = {
                    "orig_url": clean,
                    "save_dir": save_dir or self.bridge.settings.download_dir,
                    "grabbed_id": grabbed_id,
                    "replace_download_id": replace_download_id,
                    "route_id": route_meta["route_id"],
                    "route_label": route_meta["route_label"],
                    "proxy_url": route_meta["proxy_url"],
                }
                self._unwrap_mode = bool(unwrap_mode)
                self._skip_preintercept = bool(skip_preintercept)
                self._preintercept_claimed = False
                self._session_seq += 1
                cur_seq = self._session_seq
                self._recent_requests.clear()
                self._current_url = clean
                self._proxy_auth = (auth_user, auth_pass)
                self._proxy_auth_attempted.clear()
                stale_tids = [
                    t
                    for t in (self._allowed_page_targets | self._visited_primary_targets)
                    if t and t != self._primary_target_id
                ]
                self._allowed_page_targets.clear()
                self._allowed_target_sessions.clear()
                self._visited_primary_targets.clear()
                if self._primary_target_id:
                    self._allowed_page_targets.add(self._primary_target_id)
                    self._visited_primary_targets.add(self._primary_target_id)
                for st_tid in stale_tids:
                    self._configured_targets.discard(st_tid)
                live_ws_for_stale = self._ws if self.is_running() else None
                if eff_hidden:
                    self._window_minimized = False
                    self._window_hidden = True
                self._countdown_last_val = None
                self._countdown_same_ticks = 0
                self._stuck_ticks = 0
                self._blank_ticks = 0
                self._last_observed_url = ""

            if live_ws_for_stale is not None and not getattr(live_ws_for_stale, "_closed", True):
                for st_tid in stale_tids:
                    try:
                        live_ws_for_stale.send("Target.closeTarget", {"targetId": st_tid})
                    except Exception:
                        pass

            if self.is_running():
                if self._navigate_existing(clean, focus=not eff_hidden):
                    with self._lock:
                        if eff_hidden:
                            ws_hide = self._ws
                            tid_hide = self._primary_target_id
                        else:
                            ws_hide = None
                            tid_hide = ""
                            self._window_hidden = False
                            self._window_minimized = False
                    if eff_hidden and ws_hide is not None and tid_hide:
                        self._hide_window_offscreen(ws_hide, tid_hide)
                    self._start_flow_assistant(cur_seq, flow_stop)
                    return
                self._terminate_proc()

            with self._lock:
                self._window_minimized = False
                self._window_hidden = eff_hidden

            # Remove stale Chromium profile singleton locks left by prior crashes.
            # Evaluate liveness ONCE from SingletonLock / Win32 lockfile before touching socket/cookie files.
            profile_is_live = self._is_chromium_profile_live(profile_dir)
            if not profile_is_live:
                for lock_name in ("SingletonLock", "SingletonSocket", "SingletonCookie", "lockfile"):
                    lp = profile_dir / lock_name
                    if lp.is_symlink() or lp.exists():
                        try:
                            lp.unlink()
                        except OSError:
                            pass

            cdp_port = _free_local_port()
            ephemeral_dir: Path | None = None
            launch_profile = profile_dir
            if profile_is_live:
                # An orphaned Chromium still holds SingletonLock/lockfile; use an isolated session profile
                # so CDP attaches reliably instead of Chromium exiting immediately.
                ephemeral_dir = root / f"profile-session-{cdp_port}"
                ephemeral_dir.mkdir(parents=True, exist_ok=True)
                if os.name != "nt" and sys.platform != "win32":
                    try:
                        ephemeral_dir.chmod(0o700)
                    except OSError:
                        pass
                launch_profile = ephemeral_dir

            chrome_args = self._build_chromium_launch_args(
                launch_profile,
                cdp_port,
                proxy_server_arg=proxy_server_arg,
                hidden=eff_hidden,
            )
            if browser_spec.get("kind") == "flatpak":
                fp_id = str(browser_spec.get("flatpak_id") or "")
                cmd = ["flatpak", "run", f"--filesystem={root}", fp_id, *chrome_args]
            else:
                base_cmd = list(browser_spec.get("command") or [])
                if not base_cmd:
                    if ephemeral_dir is not None:
                        _safe_rmtree(ephemeral_dir)
                    raise RuntimeError("Missing browser executable")
                cmd = [*base_cmd, *chrome_args]

            popen_spawn_kw: dict[str, Any] = (
                {"creationflags": _CREATE_NO_WINDOW | _CREATE_NEW_PROCESS_GROUP}
                if (os.name == "nt" or sys.platform == "win32")
                else {"start_new_session": True}
            )
            if eff_hidden and (os.name == "nt" or sys.platform == "win32") and hasattr(subprocess, "STARTUPINFO"):
                try:
                    si = subprocess.STARTUPINFO()  # type: ignore[attr-defined]
                    si.dwFlags |= getattr(subprocess, "STARTF_USESHOWWINDOW", 0x00000001)
                    si.wShowWindow = 4  # SW_SHOWNOACTIVATE (offscreen without stealing focus)
                    popen_spawn_kw["startupinfo"] = si
                except Exception:
                    pass
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    **popen_spawn_kw,
                )
            except Exception:
                if ephemeral_dir is not None:
                    _safe_rmtree(ephemeral_dir)
                raise

            def _reap_failed_proc() -> None:
                _terminate_process_tree(proc)
                if ephemeral_dir is not None:
                    _safe_rmtree(ephemeral_dir)

            ver_info: dict[str, Any] | None = None
            deadline = time.monotonic() + 10.0
            with httpx.Client(trust_env=False, timeout=0.5) as cdp_http:
                while time.monotonic() < deadline:
                    if proc.poll() is not None or self._shut_down:
                        break
                    try:
                        r = cdp_http.get(f"http://127.0.0.1:{cdp_port}/json/version")
                        if r.status_code == 200:
                            ver_info = r.json()
                            break
                    except Exception:
                        time.sleep(0.05)

            if self._shut_down:
                _reap_failed_proc()
                raise RuntimeError("Capture browser manager is shut down")
            if not ver_info or not ver_info.get("webSocketDebuggerUrl"):
                _reap_failed_proc()
                raise RuntimeError("Timed out connecting to Chromium DevTools Protocol")

            try:
                ws_holder: list[_CdpWebSocket | None] = [None]
                ws = _CdpWebSocket(
                    str(ver_info["webSocketDebuggerUrl"]),
                    on_event=self._on_cdp_event,
                    on_disconnect=lambda h=ws_holder: self._on_ws_disconnect(h[0]),
                    timeout=5.0,
                )
                ws_holder[0] = ws
            except Exception:
                _reap_failed_proc()
                raise

            with self._lock:
                self._proc = proc
                self._ws = ws
                self._cdp_port = cdp_port
                self._ephemeral_profile_dir = ephemeral_dir
                self._user_agent = str(ver_info.get("User-Agent") or USER_AGENT)
                self._active_proxy_sig = desired_sig

            try:
                ws.call(
                    "Browser.setDownloadBehavior",
                    {"behavior": "allowAndName", "downloadPath": str(staging_dir), "eventsEnabled": True},
                    timeout=4.0,
                )
                ws.call("Target.setDiscoverTargets", {"discover": True}, timeout=4.0)
                try:
                    fetch_params: dict[str, Any] = {
                        "patterns": [{"urlPattern": "*", "resourceType": "Document", "requestStage": "Request"}],
                    }
                    if bool(auth_user or auth_pass):
                        fetch_params["handleAuthRequests"] = True
                    ws.call("Fetch.enable", fetch_params, timeout=4.0)
                except Exception:
                    pass
                t_res = ws.call("Target.getTargets", {}, timeout=3.0)
                page_targets = [
                    t for t in (t_res.get("targetInfos") or [])
                    if t.get("type") == "page" and not _is_internal_browser_url(str(t.get("url") or ""))
                ]
                # Prefer the --app=about:blank window target over any welcome/NTP page on Windows Edge/Chrome
                chosen_tid = ""
                for t in page_targets:
                    if str(t.get("url") or "").strip().lower().startswith("about:blank"):
                        chosen_tid = str(t.get("targetId") or "")
                        break
                if not chosen_tid and page_targets:
                    chosen_tid = str(page_targets[0].get("targetId") or "")
                if chosen_tid:
                    self._bind_primary_target(chosen_tid)
                # Navigate only AFTER CDP download/fetch hooks are armed so fast 302s are never missed
                if not self._navigate_existing(clean, focus=not eff_hidden):
                    created = ws.call("Target.createTarget", {"url": clean}, timeout=4.0)
                    new_tid = str((created or {}).get("targetId") or "")
                    if new_tid:
                        self._bind_primary_target(new_tid)
                        if eff_hidden:
                            self._hide_window_offscreen(ws, new_tid)
                self._start_flow_assistant(cur_seq, flow_stop)
            except Exception as exc:
                self._terminate_proc()
                raise RuntimeError(f"Failed initializing Chromium CDP capture: {exc}") from exc

    def _configure_target_session(self, ws: Any, session_id: str) -> None:
        if not ws or getattr(ws, "_closed", True) or not session_id:
            return
        try:
            ws.call("Network.enable", {}, timeout=2.5, session_id=session_id)
        except Exception:
            pass
        try:
            ws.call(
                "Network.setBlockedURLs",
                {"urls": list(CDP_BLOCKED_AD_URL_PATTERNS)},
                timeout=2.5,
                session_id=session_id,
            )
        except Exception:
            pass
        try:
            ws.call("Page.enable", {}, timeout=2.5, session_id=session_id)
        except Exception:
            pass
        try:
            ws.call(
                "Page.addScriptToEvaluateOnNewDocument",
                {"source": CHROMIUM_NEW_DOC_GUARD_JS},
                timeout=2.5,
                session_id=session_id,
            )
        except Exception:
            pass
        try:
            ws.call(
                "Runtime.evaluate",
                {"expression": CHROMIUM_NEW_DOC_GUARD_JS, "returnByValue": False},
                timeout=2.0,
                session_id=session_id,
            )
        except Exception:
            pass
        try:
            ws.call(
                "Emulation.setFocusEmulationEnabled",
                {"enabled": True},
                timeout=1.5,
                session_id=session_id,
            )
        except Exception:
            pass

    def _bind_primary_target(self, target_id: str) -> None:
        with self._lock:
            ws = self._ws
        if not target_id or not ws:
            return
        try:
            att = ws.call("Target.attachToTarget", {"targetId": target_id, "flatten": True}, timeout=3.0)
            sid = str(att.get("sessionId") or "")
            with self._lock:
                self._primary_target_id = target_id
                self._primary_session_id = sid
                self._allowed_page_targets.add(target_id)
                self._visited_primary_targets.add(target_id)
                if sid:
                    self._configured_targets.add(target_id)
            if sid:
                self._configure_target_session(ws, sid)
        except Exception:
            with self._lock:
                self._primary_target_id = target_id
                self._allowed_page_targets.add(target_id)
                self._visited_primary_targets.add(target_id)

    def _bind_allowed_target(self, target_id: str) -> None:
        with self._lock:
            ws = self._ws
        if not target_id or not ws:
            return
        try:
            att = ws.call("Target.attachToTarget", {"targetId": target_id, "flatten": True}, timeout=3.0)
            sid = str(att.get("sessionId") or "")
            should_hide = False
            if sid:
                with self._lock:
                    self._allowed_target_sessions[target_id] = sid
                    should_hide = bool(self._window_hidden)
                self._configure_target_session(ws, sid)
                if should_hide:
                    self._hide_window_offscreen(ws, target_id)
        except Exception:
            with self._lock:
                self._configured_targets.discard(target_id)
                self._allowed_target_sessions.pop(target_id, None)

    def _is_auto_advance_enabled(self) -> bool:
        val = getattr(getattr(self.bridge, "settings", None), "capture_auto_advance", True)
        return val if isinstance(val, bool) else True

    def _start_flow_assistant(self, expected_seq: int, stop_event: threading.Event) -> None:
        with self._lock:
            unwrap = self._unwrap_mode
        if unwrap or not self._is_auto_advance_enabled():
            return
        threading.Thread(
            target=self._flow_assistant_loop,
            args=(expected_seq, stop_event),
            name=f"aether-cdp-flow-{expected_seq}",
            daemon=True,
        ).start()

    def _flow_assistant_loop(self, expected_seq: int, stop_event: threading.Event) -> None:
        while not stop_event.wait(1.2):
            with self._lock:
                if (
                    self._shut_down
                    or self._session_seq != expected_seq
                    or self._unwrap_mode
                    or self._preintercept_claimed
                    or bool(self._live_downloads)
                ):
                    return
                ws = self._ws
                tid = self._primary_target_id
                sid = self._primary_session_id
                extra_sessions = list(self._allowed_target_sessions.items())
            if ws is None or getattr(ws, "_closed", True) or not self.is_running():
                return
            if not self._is_auto_advance_enabled():
                if self._is_window_hidden_or_minimized(ws, tid):
                    self._restore_and_focus_window(ws, tid, sid)
                return
            if not sid and tid:
                self._bind_primary_target(tid)
                with self._lock:
                    sid = self._primary_session_id
            if not sid and not extra_sessions:
                continue

            raw_val: str | None = None
            eval_sid = sid
            if sid:
                try:
                    res = ws.call(
                        "Runtime.evaluate",
                        {"expression": FLOW_ASSISTANT_PROBE_JS, "returnByValue": True},
                        timeout=2.0,
                        session_id=sid,
                    )
                    cand = ((res or {}).get("result") or {}).get("value") if isinstance(res, dict) else None
                    if isinstance(cand, str) and cand:
                        raw_val = cand
                except Exception:
                    # Session ID can swap after cross-site navigation (Site Isolation); re-bind primary target
                    if tid:
                        self._bind_primary_target(tid)

            # If Step 1 opened Step 2 in a same-family new tab (_allowed_target_sessions), evaluate it too
            primary_state = ""
            if raw_val:
                try:
                    p_obj = json.loads(raw_val)
                    if isinstance(p_obj, dict):
                        primary_state = str(p_obj.get("state") or "")
                except Exception:
                    primary_state = ""
            if extra_sessions and (not raw_val or primary_state in ("idle", "already_clicked")):
                with self._lock:
                    visited_primaries = set(self._visited_primary_targets)
                for sub_tid, sub_sid in reversed(extra_sessions):
                    if not sub_sid or sub_sid == sid:
                        continue
                    try:
                        sub_res = ws.call(
                            "Runtime.evaluate",
                            {"expression": FLOW_ASSISTANT_PROBE_JS, "returnByValue": True},
                            timeout=2.0,
                            session_id=sub_sid,
                        )
                        sub_val = ((sub_res or {}).get("result") or {}).get("value") if isinstance(sub_res, dict) else None
                        if isinstance(sub_val, str) and sub_val:
                            try:
                                sub_obj = json.loads(sub_val)
                            except Exception:
                                sub_obj = {}
                            sub_state = str(sub_obj.get("state") or "") if isinstance(sub_obj, dict) else ""
                            sub_reason = str(sub_obj.get("reason") or "") if isinstance(sub_obj, dict) else ""
                            if sub_reason == "blank_page":
                                continue
                            if sub_state in ("idle", "already_clicked") and sub_tid in visited_primaries:
                                continue
                            raw_val = sub_val
                            eval_sid = sub_sid
                            with self._lock:
                                if self._session_seq == expected_seq:
                                    self._primary_target_id = sub_tid
                                    self._primary_session_id = sub_sid
                                    self._allowed_page_targets.add(sub_tid)
                                    self._visited_primary_targets.add(sub_tid)
                            break
                    except Exception:
                        with self._lock:
                            self._allowed_target_sessions.pop(sub_tid, None)

            if isinstance(raw_val, str) and raw_val:
                self._handle_flow_probe_result(raw_val, expected_seq, session_id=eval_sid)

    def _build_cooldown_snapshot(self) -> dict[str, Any]:
        with self._lock:
            ctx = dict(self._context or {})
            cur_url = self._current_url or ctx.get("orig_url", "")
            seq = self._session_seq
            skip_pre = bool(self._skip_preintercept)
        return {
            "orig_url": ctx.get("orig_url", ""),
            "current_url": cur_url,
            "save_dir": ctx.get("save_dir", ""),
            "grabbed_id": ctx.get("grabbed_id", ""),
            "replace_download_id": ctx.get("replace_download_id", ""),
            "route_id": ctx.get("route_id", "direct") or "direct",
            "route_label": _sanitize_route_label(ctx.get("route_label", "")),
            "skip_preintercept": skip_pre,
            "session_seq": seq,
        }

    def _is_window_hidden_or_minimized(self, ws: Any, target_id: str) -> bool:
        with self._lock:
            if self._window_minimized or self._window_hidden:
                return True
        if ws is None or getattr(ws, "_closed", True) or not target_id:
            return False
        try:
            win_info = ws.call("Browser.getWindowForTarget", {"targetId": target_id}, timeout=1.5)
            bounds = win_info.get("bounds") if isinstance(win_info, dict) else None
            wstate = str((bounds or {}).get("windowState") or "").lower()
            if wstate in ("minimized", "hidden"):
                return True
            left = int((bounds or {}).get("left") or 0)
            top = int((bounds or {}).get("top") or 0)
            return left < -500 or top < -500
        except Exception:
            return False

    def _dispatch_cdp_trusted_click(self, ws: Any, session_id: str, x: int, y: int) -> None:
        if ws is None or getattr(ws, "_closed", True) or not session_id:
            return
        try:
            ws.call(
                "Input.dispatchMouseEvent",
                {"type": "mouseMoved", "x": x, "y": y, "button": "none", "buttons": 0},
                timeout=1.5,
                session_id=session_id,
            )
            ws.call(
                "Input.dispatchMouseEvent",
                {"type": "mousePressed", "x": x, "y": y, "button": "left", "buttons": 1, "clickCount": 1},
                timeout=1.5,
                session_id=session_id,
            )
            ws.call(
                "Input.dispatchMouseEvent",
                {"type": "mouseReleased", "x": x, "y": y, "button": "left", "buttons": 0, "clickCount": 1},
                timeout=1.5,
                session_id=session_id,
            )
        except Exception:
            try:
                ws.call(
                    "Runtime.evaluate",
                    {
                        "expression": "(() => { const el = window.__aetherLastClickedEl; if (el && typeof el.click === 'function') { el.click(); return; } const n = document.querySelectorAll('[data-aether-clicked=\"1\"]'); if (n.length) n[n.length - 1].click(); })()",
                        "returnByValue": False,
                    },
                    timeout=1.5,
                    session_id=session_id,
                )
            except Exception:
                pass

    def _handle_flow_probe_result(self, raw_json: str, expected_seq: int, *, session_id: str = "") -> None:
        try:
            data = json.loads(raw_json) if raw_json else {}
        except Exception:
            return
        if not isinstance(data, dict):
            return
        state = str(data.get("state") or "")
        reason = str(data.get("reason") or "")
        page_url = str(data.get("url") or "")
        with self._lock:
            if (
                self._session_seq != expected_seq
                or self._preintercept_claimed
                or bool(self._live_downloads)
            ):
                return
            ws = self._ws
            tid = self._primary_target_id
            sid = session_id or self._primary_session_id
            if page_url and page_url != self._last_observed_url:
                self._last_observed_url = page_url
                self._stuck_ticks = 0

        if state == "cdp_click":
            with self._lock:
                self._countdown_last_val = None
                self._countdown_same_ticks = 0
                self._stuck_ticks = 0
            if ws is not None and sid:
                cx = int(data.get("x") or 0)
                cy = int(data.get("y") or 0)
                self._dispatch_cdp_trusted_click(ws, sid, cx, cy)
            return

        if state == "clicked":
            with self._lock:
                self._countdown_last_val = None
                self._countdown_same_ticks = 0
                self._stuck_ticks = 0
            return

        if state == "human_gate":
            need_toast = False
            need_restore = False
            with self._lock:
                self._countdown_last_val = None
                self._countdown_same_ticks = 0
                self._stuck_ticks = 0
                if self._human_gate_notified_seq != expected_seq:
                    self._human_gate_notified_seq = expected_seq
                    need_toast = True
                    need_restore = True
                elif self._window_minimized or self._window_hidden:
                    need_restore = True
            if need_restore and ws is not None:
                self._restore_and_focus_window(ws, tid, sid)
            if need_toast:
                self.bridge.emit_event(
                    "toast",
                    {
                        "type": "info",
                        "title": "Human Verification Required",
                        "message": HUMAN_GATE_BANNER_TEXT,
                    },
                )
            return

        if state == "cooldown":
            fire_hook = False
            with self._lock:
                self._countdown_last_val = None
                self._countdown_same_ticks = 0
                self._stuck_ticks = 0
                if self._cooldown_notified_seq != expected_seq:
                    self._cooldown_notified_seq = expected_seq
                    self._flow_stop_event.set()
                    fire_hook = True
            if fire_hook:
                host_key = str(data.get("host_key") or "")
                wait_seconds = max(1, int(data.get("wait_seconds") or 1800))
                message = str(data.get("message") or "Host free download cooldown active")
                snap = self._build_cooldown_snapshot()
                cb = getattr(self.bridge, "on_capture_cooldown", None)
                if callable(cb):
                    try:
                        cb(snap, host_key, wait_seconds, message)
                    except Exception:
                        pass
            return

        if state == "countdown":
            secs = max(0, int(data.get("seconds") or 0))
            should_check_stall = False
            with self._lock:
                self._stuck_ticks = 0
                if self._countdown_last_val == secs:
                    self._countdown_same_ticks += 1
                else:
                    self._countdown_last_val = secs
                    self._countdown_same_ticks = 1
                if (
                    self._countdown_same_ticks >= 3
                    and self._countdown_stall_revealed_seq != expected_seq
                ):
                    should_check_stall = True
            if should_check_stall and ws is not None and self._is_window_hidden_or_minimized(ws, tid):
                with self._lock:
                    self._countdown_stall_revealed_seq = expected_seq
                self._restore_and_focus_window(ws, tid, sid)
            return

        should_reveal_stuck = False
        with self._lock:
            self._countdown_last_val = None
            self._countdown_same_ticks = 0
            if state in ("idle", "already_clicked"):
                if reason == "blank_page":
                    self._blank_ticks += 1
                    if self._blank_ticks > 4:
                        self._stuck_ticks += 1
                else:
                    self._stuck_ticks += 1
                if self._stuck_ticks >= 7 and self._stuck_revealed_seq != expected_seq:
                    should_reveal_stuck = True

        if should_reveal_stuck and ws is not None and self._is_window_hidden_or_minimized(ws, tid):
            with self._lock:
                self._stuck_revealed_seq = expected_seq
            self._restore_and_focus_window(ws, tid, sid)
            if hasattr(self.bridge, "emit_event"):
                self.bridge.emit_event(
                    "toast",
                    {
                        "type": "info",
                        "title": "Manual Browser Step Needed",
                        "message": "Automatic capture could not find the next button — complete the step in the browser window.",
                    },
                )

    def _hide_window_offscreen(self, ws: Any, target_id: str) -> None:
        if ws is None or getattr(ws, "_closed", True) or not target_id:
            return
        try:
            win_info = ws.call("Browser.getWindowForTarget", {"targetId": target_id}, timeout=1.5)
            wid = win_info.get("windowId") if isinstance(win_info, dict) else None
            if wid is not None:
                ws.call("Browser.setWindowBounds", {"windowId": wid, "bounds": {"windowState": "normal"}}, timeout=1.5)
                ws.call(
                    "Browser.setWindowBounds",
                    {"windowId": wid, "bounds": {"left": -2400, "top": -2400, "width": 1040, "height": 760}},
                    timeout=1.5,
                )
                with self._lock:
                    self._window_hidden = True
                    self._window_minimized = False
        except Exception:
            pass

    def _restore_and_focus_window(self, ws: Any, target_id: str, session_id: str) -> None:
        with self._lock:
            was_hidden = self._window_hidden
            self._window_hidden = False
            self._window_minimized = False
            other_tids = [t for t in self._allowed_target_sessions if t and t != target_id]
        if was_hidden and other_tids:
            for o_tid in other_tids:
                try:
                    o_info = ws.call("Browser.getWindowForTarget", {"targetId": o_tid}, timeout=1.5)
                    o_wid = o_info.get("windowId") if isinstance(o_info, dict) else None
                    o_bounds = o_info.get("bounds") if isinstance(o_info, dict) else None
                    if o_wid is not None and (
                        int((o_bounds or {}).get("left") or 0) < -500 or int((o_bounds or {}).get("top") or 0) < -500
                    ):
                        ws.call(
                            "Browser.setWindowBounds",
                            {"windowId": o_wid, "bounds": {"windowState": "normal"}},
                            timeout=1.5,
                        )
                        ws.call(
                            "Browser.setWindowBounds",
                            {"windowId": o_wid, "bounds": {"left": 160, "top": 110, "width": 1040, "height": 760}},
                            timeout=1.5,
                        )
                except Exception:
                    pass
        if target_id:
            try:
                win_info = ws.call("Browser.getWindowForTarget", {"targetId": target_id}, timeout=1.5)
                wid = win_info.get("windowId") if isinstance(win_info, dict) else None
                bounds = win_info.get("bounds") if isinstance(win_info, dict) else None
                if wid is not None:
                    left = int((bounds or {}).get("left") or 0)
                    top = int((bounds or {}).get("top") or 0)
                    if was_hidden or left < -500 or top < -500:
                        ws.call(
                            "Browser.setWindowBounds",
                            {"windowId": wid, "bounds": {"windowState": "normal"}},
                            timeout=1.5,
                        )
                        ws.call(
                            "Browser.setWindowBounds",
                            {"windowId": wid, "bounds": {"left": 140, "top": 90, "width": 1040, "height": 760}},
                            timeout=1.5,
                        )
                    else:
                        ws.send("Browser.setWindowBounds", {"windowId": wid, "bounds": {"windowState": "normal"}})
            except Exception:
                pass
        if session_id:
            try:
                ws.send("Page.bringToFront", {}, session_id=session_id)
            except Exception:
                pass

    def _navigate_existing(self, url: str, *, focus: bool = True) -> bool:
        with self._lock:
            ws = self._ws
            sid = self._primary_session_id
            tid = self._primary_target_id
        if ws is None or ws._closed:
            return False
        try:
            if not sid and tid:
                self._bind_primary_target(tid)
                sid = self._primary_session_id
            if sid:
                try:
                    ws.call("Page.navigate", {"url": url}, timeout=4.0, session_id=sid)
                    if focus:
                        self._restore_and_focus_window(ws, tid, sid)
                    else:
                        self._hide_window_offscreen(ws, tid)
                    return True
                except Exception:
                    with self._lock:
                        self._primary_session_id = ""
                        self._primary_target_id = ""
                    tid = ""
                    sid = ""
            created = ws.call("Target.createTarget", {"url": url}, timeout=4.0)
            new_tid = str(created.get("targetId") or "")
            if new_tid:
                self._bind_primary_target(new_tid)
                if tid and tid != new_tid:
                    try:
                        ws.send("Target.closeTarget", {"targetId": tid})
                    except Exception:
                        pass
                if focus:
                    self._restore_and_focus_window(ws, new_tid, self._primary_session_id)
                else:
                    self._hide_window_offscreen(ws, new_tid)
                return True
        except Exception:
            return False
        return False

    def _on_ws_disconnect(self, disconnected_ws: _CdpWebSocket | None = None) -> None:
        with self._lock:
            if disconnected_ws is not None and self._ws is not disconnected_ws:
                return
            stale = [
                (gid, st)
                for gid, st in self._live_downloads.items()
                if st.get("handoff_mode") != "http" and not st.get("promoted")
            ]
            for _gid, st in stale:
                if not st.get("failed_early"):
                    st["failed_early"] = "Capture browser window closed before download finished"
                if st.get("handoff_mode") == "probing":
                    st["cancelled"] = True
            self._live_downloads.clear()
        self._terminate_proc(expected_ws=disconnected_ws)
        for _gid, st in stale:
            dl_item = st.get("dl_item")
            if st.get("handoff_mode") == "browser" and dl_item is not None and not st.get("cancelled") and not st.get("promoted"):
                self.bridge.downloader.fail_webkit_download(dl_item.id, "Capture browser window closed before download finished")

    def _on_cdp_event(self, method: str, params: dict[str, Any]) -> None:
        if method == "Target.attachedToTarget":
            sid_att = str(params.get("sessionId") or "")
            tinfo_att = params.get("targetInfo") or {}
            if tinfo_att.get("type") == "page" and sid_att:
                tid_att = str(tinfo_att.get("targetId") or "")
                turl_att = str(tinfo_att.get("url") or "")
                if not tid_att or _is_internal_browser_url(turl_att):
                    return
                cfg_ws: Any = None
                with self._lock:
                    orig_u = self._context.get("orig_url", "")
                    if tid_att == self._primary_target_id:
                        self._primary_session_id = sid_att
                    else:
                        is_ok_att = tid_att in self._allowed_page_targets or (
                            not is_known_ad_url(turl_att)
                            and (
                                not turl_att
                                or turl_att.startswith(("about:", "data:", "blob:"))
                                or is_allowed_capture_navigation(turl_att, orig_u)
                                or is_preintercept_download_url(turl_att, orig_u)
                                or is_direct_extension(turl_att)
                            )
                        )
                        if is_ok_att:
                            self._allowed_page_targets.add(tid_att)
                            self._allowed_target_sessions[tid_att] = sid_att
                            should_hide_att = bool(self._window_hidden)
                            if tid_att not in self._configured_targets:
                                self._configured_targets.add(tid_att)
                                cfg_ws = self._ws
                            elif should_hide_att:
                                cfg_ws = self._ws
                        else:
                            should_hide_att = False
                if cfg_ws is not None:
                    def _init_att_target(w_obj: Any = cfg_ws, t_id: str = tid_att, s_id: str = sid_att, hide_it: bool = should_hide_att) -> None:
                        self._configure_target_session(w_obj, s_id)
                        if hide_it:
                            self._hide_window_offscreen(w_obj, t_id)

                    threading.Thread(target=_init_att_target, daemon=True).start()
            return

        if method == "Target.detachedFromTarget":
            sid_det = str(params.get("sessionId") or "")
            tid_det = str(params.get("targetId") or "")
            with self._lock:
                if (sid_det and sid_det == self._primary_session_id) or (tid_det and tid_det == self._primary_target_id):
                    self._primary_session_id = ""
                for k_tid, v_sid in list(self._allowed_target_sessions.items()):
                    if k_tid == tid_det or (sid_det and v_sid == sid_det):
                        self._allowed_target_sessions.pop(k_tid, None)
            return

        if method in ("Target.targetCreated", "Target.targetInfoChanged"):
            tinfo = params.get("targetInfo") or {}
            if tinfo.get("type") != "page":
                return
            tid = str(tinfo.get("targetId") or "")
            turl = str(tinfo.get("url") or "")
            if not tid or _is_internal_browser_url(turl):
                return
            need_bind = False
            with self._lock:
                if not self._primary_target_id:
                    self._primary_target_id = tid
                    need_bind = True
                is_primary = tid == self._primary_target_id
                orig_url = self._context.get("orig_url", "")
                unwrap = self._unwrap_mode
                ws = self._ws
            if need_bind:
                threading.Thread(target=self._bind_primary_target, args=(tid,), daemon=True).start()
            if not is_primary:
                if turl and not turl.startswith(("about:", "data:", "blob:")):
                    if (
                        unwrap
                        and not is_known_ad_url(turl)
                        and not is_ad_shortener_host(turl)
                        and (is_file_host(turl) or is_media_host(turl) or is_direct_extension(turl) or turl.lower().startswith("magnet:"))
                    ):
                        with self._lock:
                            self._unwrap_mode = False
                            grabbed_id = self._context.get("grabbed_id", "")
                            cur_seq = self._session_seq
                        threading.Thread(
                            target=self._handle_unwrap,
                            args=(grabbed_id, turl),
                            kwargs={"expected_session_seq": cur_seq},
                            daemon=True,
                        ).start()
                        return
                    allow_cdn_popup = (
                        not is_known_ad_url(turl)
                        and (is_preintercept_download_url(turl, orig_url) or is_direct_extension(turl))
                    )
                    if is_known_ad_url(turl) or (
                        not unwrap and not allow_cdn_popup and not is_allowed_capture_navigation(turl, orig_url)
                    ):
                        with self._lock:
                            self._allowed_page_targets.discard(tid)
                            self._configured_targets.discard(tid)
                        if ws is not None:
                            try:
                                ws.send("Target.closeTarget", {"targetId": tid})
                            except Exception:
                                pass
                    else:
                        bind_allowed = False
                        with self._lock:
                            self._allowed_page_targets.add(tid)
                            if tid not in self._configured_targets:
                                self._configured_targets.add(tid)
                                bind_allowed = True
                        if bind_allowed:
                            threading.Thread(target=self._bind_allowed_target, args=(tid,), daemon=True).start()
                elif tid:
                    bind_allowed = False
                    with self._lock:
                        self._allowed_page_targets.add(tid)
                        if tid not in self._configured_targets:
                            self._configured_targets.add(tid)
                            bind_allowed = True
                    if bind_allowed:
                        threading.Thread(target=self._bind_allowed_target, args=(tid,), daemon=True).start()
                return
            if turl:
                with self._lock:
                    self._current_url = turl
                if (
                    unwrap
                    and not turl.startswith(("about:", "data:", "blob:"))
                    and not is_known_ad_url(turl)
                    and not is_ad_shortener_host(turl)
                    and (is_file_host(turl) or is_media_host(turl) or is_direct_extension(turl) or turl.lower().startswith("magnet:"))
                ):
                    with self._lock:
                        self._unwrap_mode = False
                        grabbed_id = self._context.get("grabbed_id", "")
                        cur_seq = self._session_seq
                    threading.Thread(
                        target=self._handle_unwrap,
                        args=(grabbed_id, turl),
                        kwargs={"expected_session_seq": cur_seq},
                        daemon=True,
                    ).start()
            return

        if method == "Fetch.authRequired":
            req_id = str(params.get("requestId") or "")
            if not req_id:
                return
            challenge = params.get("authChallenge") if isinstance(params.get("authChallenge"), dict) else {}
            source = str(challenge.get("source") or params.get("source") or "")
            is_proxy = bool(
                source.lower() == "proxy"
                or challenge.get("isProxy") is True
                or params.get("isProxy") is True
            )
            auth_resp: dict[str, str]
            with self._lock:
                ws = self._ws
                auth_user, auth_pass = self._proxy_auth
                has_creds = bool(auth_user or auth_pass)
                if not is_proxy:
                    auth_resp = {"response": "Default"}
                elif has_creds and req_id not in self._proxy_auth_attempted:
                    if len(self._proxy_auth_attempted) >= 256:
                        self._proxy_auth_attempted.pop(next(iter(self._proxy_auth_attempted)))
                    self._proxy_auth_attempted[req_id] = True
                    auth_resp = {
                        "response": "ProvideCredentials",
                        "username": auth_user,
                        "password": auth_pass,
                    }
                else:
                    auth_resp = {"response": "CancelAuth"}
            if ws is not None and not ws._closed:
                try:
                    ws.send(
                        "Fetch.continueWithAuth",
                        {"requestId": req_id, "authChallengeResponse": auth_resp},
                    )
                except Exception:
                    pass
            return

        if method == "Fetch.requestPaused":
            req_id = str(params.get("requestId") or "")
            if not req_id:
                return
            req = params.get("request") or {}
            url = str(req.get("url") or "")
            http_method = str(req.get("method") or "GET")
            frame_id = str(params.get("frameId") or "")
            redir_id = str(params.get("redirectedRequestId") or "")
            is_redirect = bool(redir_id)
            req_headers = dict(req.get("headers") or {}) if isinstance(req.get("headers"), dict) else {}
            with self._lock:
                ws = self._ws
                orig_url = self._context.get("orig_url", "")
                cur_url = self._current_url or orig_url
                unwrap = self._unwrap_mode
                skip_pre = self._skip_preintercept
                claimed = self._preintercept_claimed
                primary_tid = self._primary_target_id
                is_subframe = bool(
                    frame_id
                    and primary_tid
                    and frame_id != primary_tid
                    and frame_id not in self._allowed_page_targets
                )
                prev_method, prev_url = self._recent_requests.get(redir_id, ("", "")) if redir_id else ("", "")
                if len(self._recent_requests) >= 64:
                    self._recent_requests.pop(next(iter(self._recent_requests)))
                self._recent_requests[req_id] = (http_method.upper(), url)
                bypassed = skip_pre or is_preintercept_bypassed(orig_url) or is_preintercept_bypassed(url)
                intercept = (
                    not unwrap
                    and not bypassed
                    and not claimed
                    and not is_subframe
                    and is_preintercept_download_url(
                        url,
                        orig_url,
                        current_url=cur_url,
                        is_redirect=is_redirect,
                        method=http_method,
                        redirect_from_method=prev_method,
                        redirect_from_url=prev_url,
                    )
                )
                pre_snap: tuple[dict[str, str], str, str, int] | None = None
                if intercept:
                    self._preintercept_claimed = True
                    self._flow_stop_event.set()
                    pre_snap = (
                        dict(self._context or {}),
                        self._current_url,
                        self._user_agent,
                        self._session_seq,
                    )
            if ws is None or ws._closed:
                return
            if intercept:
                try:
                    ws.send("Fetch.failRequest", {"requestId": req_id, "errorReason": "Aborted"})
                except Exception:
                    with self._lock:
                        self._preintercept_claimed = False
                    return
                threading.Thread(
                    target=self._handle_preintercept_download,
                    args=(url, req_headers),
                    kwargs={"session_snapshot": pre_snap},
                    name="aether-cdp-preintercept",
                    daemon=True,
                ).start()
            else:
                try:
                    ws.send("Fetch.continueRequest", {"requestId": req_id})
                except Exception:
                    pass
            return

        if method == "Target.targetDestroyed":
            tid = str(params.get("targetId") or "")
            with self._lock:
                self._allowed_page_targets.discard(tid)
                self._configured_targets.discard(tid)
                self._allowed_target_sessions.pop(tid, None)
                is_primary = bool(tid and tid == self._primary_target_id)
                cur_seq = self._session_seq
                if is_primary:
                    self._primary_target_id = ""
                    self._primary_session_id = ""
                has_active_stream = any(st.get("handoff_mode") == "browser" for st in self._live_downloads.values())
            if is_primary and not has_active_stream:
                threading.Thread(
                    target=self.close_window,
                    kwargs={"force": False, "expected_session_seq": cur_seq},
                    daemon=True,
                ).start()
            return

        if method == "Browser.downloadWillBegin":
            guid = str(params.get("guid") or "")
            dl_url = str(params.get("url") or "")
            sugg = str(params.get("suggestedFilename") or "")
            if not guid or not dl_url:
                return
            with self._lock:
                self._flow_stop_event.set()
                ctx = dict(self._context or {})
                save_dir = Path(ctx.get("save_dir") or self.bridge.settings.download_dir)
                orig_url = ctx.get("orig_url", "") or dl_url
                referer = self._current_url or orig_url
                fname = sanitize_filename(sugg or filename_from_url(dl_url), "capture_download")
                cap_state: dict[str, Any] = {
                    "id": guid,
                    "orig_url": orig_url,
                    "save_dir": save_dir,
                    "grabbed_id": ctx.get("grabbed_id", ""),
                    "replace_download_id": ctx.get("replace_download_id", ""),
                    "route_id": ctx.get("route_id", "direct") or "direct",
                    "route_label": ctx.get("route_label", ""),
                    "proxy_url": ctx.get("proxy_url", ""),
                    "referer": referer,
                    "final_url": dl_url,
                    "filename": fname,
                    "mime": "",
                    "total_bytes": 0,
                    "bytes_received": 0,
                    "last_bytes": 0,
                    "last_tick": time.monotonic(),
                    "speed_window": [],
                    "part_path": self._staging_dir / guid,
                    "target_path": save_dir / fname,
                    "handoff_mode": "probing",
                    "session_seq": self._session_seq,
                    "finished_early": False,
                    "promoted": False,
                    "early_file_path": None,
                    "cancelled": False,
                    "dl_item": None,
                }
                self._live_downloads[guid] = cap_state
            threading.Thread(
                target=self._handle_download_begin,
                args=(cap_state,),
                name=f"aether-cdp-dl-{guid[:8]}",
                daemon=True,
            ).start()
            return

        if method == "Browser.downloadProgress":
            guid = str(params.get("guid") or "")
            if not guid:
                return
            with self._lock:
                st = self._live_downloads.get(guid)
                if not st:
                    return
                state_str = str(params.get("state") or "")
                received = int(params.get("receivedBytes") or 0)
                total = int(params.get("totalBytes") or 0)
                file_path_str = str(params.get("filePath") or "")
                now = time.monotonic()
                delta = max(0, received - int(st["last_bytes"]))
                st["last_bytes"] = received
                st["bytes_received"] = received
                if total > 0:
                    st["total_bytes"] = total
                if file_path_str:
                    st["part_path"] = Path(file_path_str)
                win: list[tuple[float, int]] = st["speed_window"]
                win.append((now, delta))
                cutoff = now - 2.0
                while win and win[0][0] < cutoff:
                    win.pop(0)
                span = max(0.25, min(2.0, now - win[0][0])) if len(win) > 1 else 0.5
                bps = sum(b for _, b in win) / span
                mode = st["handoff_mode"]
                dl_item: DownloadItem | None = st.get("dl_item")
                cancelled = st["cancelled"]

            if mode == "browser" and dl_item is not None and not cancelled:
                self.bridge.downloader.update_webkit_progress(
                    dl_item.id,
                    received,
                    total,
                    bps,
                )

            if state_str == "completed":
                should_promote = False
                should_unlink = False
                with self._lock:
                    st["finished_early"] = True
                    if file_path_str:
                        st["early_file_path"] = Path(file_path_str)
                    mode = st["handoff_mode"]
                    dl_item = st.get("dl_item")
                    part_path = st.get("early_file_path") or st["part_path"]
                    target_path = st["target_path"]
                    if mode == "http":
                        should_unlink = True
                        self._live_downloads.pop(guid, None)
                    elif mode == "browser" and dl_item is not None and not st.get("promoted"):
                        st["promoted"] = True
                        should_promote = True
                if should_unlink:
                    if part_path and Path(part_path).exists():
                        try:
                            Path(part_path).unlink()
                        except OSError:
                            pass
                elif should_promote and dl_item is not None:
                    done_seq_p = int(st.get("session_seq") or 0) or None
                    threading.Thread(
                        target=self._promote_completed_stream,
                        args=(guid, dl_item.id, Path(part_path), Path(target_path)),
                        kwargs={"session_seq": done_seq_p},
                        name=f"aether-cdp-finish-{guid[:8]}",
                        daemon=True,
                    ).start()
            elif state_str == "canceled":
                should_close_empty = False
                with self._lock:
                    st = self._live_downloads.pop(guid, {})
                    if st:
                        st["failed_early"] = "Browser download cancelled"
                    same_session = int(st.get("session_seq") or 0) == self._session_seq
                    has_remaining_active = any(
                        x.get("handoff_mode") in ("browser", "probing") and not x.get("cancelled")
                        for x in self._live_downloads.values()
                    )
                    should_close_empty = bool(
                        st.get("cancelled") and same_session and not has_remaining_active
                    )
                part_path = st.get("part_path")
                if part_path:
                    for cand in (Path(part_path), Path(f"{part_path}.crdownload")):
                        if cand.exists():
                            try:
                                cand.unlink()
                            except OSError:
                                pass
                dl_item = st.get("dl_item")
                if st.get("handoff_mode") == "browser" and not st.get("cancelled") and dl_item is not None:
                    self.bridge.downloader.fail_webkit_download(dl_item.id, "Browser download cancelled")
                if should_close_empty:
                    close_seq = int(st.get("session_seq") or 0) or None
                    threading.Thread(
                        target=self.close_window,
                        kwargs={"force": False, "expected_session_seq": close_seq},
                        daemon=True,
                    ).start()

    def _handle_unwrap(
        self,
        grabbed_id: str,
        final_url: str,
        *,
        expected_session_seq: int | None = None,
    ) -> None:
        if expected_session_seq is None:
            with self._lock:
                cur_seq = self._session_seq
        else:
            cur_seq = expected_session_seq
        self._export_cookies()
        self.close_window(force=False, expected_session_seq=cur_seq)
        if self._on_unwrapped_url is not None:
            try:
                self._on_unwrapped_url(final_url)
                return
            except Exception:
                pass
        self.bridge.on_capture_unwrapped(grabbed_id, final_url)

    def _export_cookies(self) -> list[dict[str, Any]]:
        with self._lock:
            ws = self._ws
        if ws is None or ws._closed:
            return []
        try:
            res = ws.call("Storage.getCookies", {}, timeout=3.0)
            raw_cookies = res.get("cookies") or []
        except Exception:
            return []
        exported: list[dict[str, Any]] = []
        for c in raw_cookies:
            name = str(c.get("name") or "")
            if not name:
                continue
            exp_raw = float(c.get("expires") or 0)
            exp_ts = int(exp_raw) if exp_raw > 0 else 0
            exported.append(
                {
                    "domain": str(c.get("domain") or ""),
                    "path": str(c.get("path") or "/"),
                    "name": name,
                    "value": str(c.get("value") or ""),
                    "secure": bool(c.get("secure")),
                    "http_only": bool(c.get("httpOnly")),
                    "expires": exp_ts,
                }
            )
        if exported:
            try:
                save_capture_cookies(exported)
            except Exception:
                pass
        return exported

    def _minimize_window(self, *, expected_session_seq: int | None = None) -> None:
        with self._lock:
            if expected_session_seq is not None and self._session_seq != expected_session_seq:
                return
            ws = self._ws
            tid = self._primary_target_id
        if ws is None or ws._closed or not tid:
            return
        try:
            win_info = ws.call("Browser.getWindowForTarget", {"targetId": tid}, timeout=2.0)
            wid = win_info.get("windowId")
            if wid is not None:
                ws.send("Browser.setWindowBounds", {"windowId": wid, "bounds": {"windowState": "minimized"}})
                with self._lock:
                    if expected_session_seq is None or self._session_seq == expected_session_seq:
                        self._window_minimized = True
        except Exception:
            pass

    def _handle_preintercept_download(
        self,
        final_url: str,
        req_headers: dict[str, Any],
        *,
        session_snapshot: tuple[dict[str, str], str, str, int] | None = None,
    ) -> None:
        if session_snapshot is not None:
            ctx, cur_page_url, ua, cur_seq = session_snapshot
        else:
            with self._lock:
                ctx = dict(self._context or {})
                cur_page_url = self._current_url
                ua = self._user_agent
                cur_seq = self._session_seq
        exported = self._export_cookies()
        cookie_hdr = _cookie_header_for_url(exported, final_url)
        save_dir = Path(ctx.get("save_dir") or self.bridge.settings.download_dir)
        orig_url = ctx.get("orig_url", "") or final_url
        referer = cur_page_url or orig_url
        grabbed_id = ctx.get("grabbed_id", "")
        replace_download_id = ctx.get("replace_download_id", "")

        for k, v in req_headers.items():
            if str(k).lower() == "referer" and str(v or "").strip():
                referer = str(v).strip()
                break

        extra_headers: dict[str, str] = {"User-Agent": ua}
        if referer:
            extra_headers["Referer"] = referer
        if cookie_hdr:
            extra_headers["Cookie"] = cookie_hdr

        # Enqueue native download immediately so zero ms are wasted waiting for Chromium teardown
        fname = _guess_preintercept_filename(final_url, orig_url)
        cap_state = {
            "orig_url": orig_url,
            "save_dir": save_dir,
            "mime": "",
            "route_id": ctx.get("route_id", "direct") or "direct",
            "route_label": ctx.get("route_label", ""),
            "proxy_url": ctx.get("proxy_url", ""),
        }
        # Leave supports_range=False so Stream-First dynamic splitting starts with 1 virgin GET
        # (zero HEAD probes) and automatically scales to multi-chunk if the server proves HTTP 206.
        dl_item = _make_capture_download_item(
            cap_state,
            engine="http",
            resolved_url=final_url,
            filename=fname,
            size_bytes=0,
            supports_range=False,
            extra_headers=extra_headers,
            quality_label="Captured",
            auto_extract=self.bridge.settings.auto_extract,
        )
        self.bridge.on_capture_completed(grabbed_id, replace_download_id)
        self.bridge.downloader.enqueue_items([dl_item])

        # Close Chromium asynchronously (or minimize & re-arm if another browser stream is active in this session)
        with self._lock:
            same_session = self._session_seq == cur_seq
            has_other_stream = any(
                st.get("handoff_mode") in ("browser", "probing") and not st.get("cancelled")
                for st in self._live_downloads.values()
            )
            if has_other_stream and same_session:
                self._preintercept_claimed = False
        if has_other_stream:
            if same_session:
                self._minimize_window(expected_session_seq=cur_seq)
        else:
            threading.Thread(
                target=self.close_window,
                kwargs={"force": False, "skip_cookie_export": True, "expected_session_seq": cur_seq},
                name="aether-cdp-close-pre",
                daemon=True,
            ).start()

        self.bridge.emit_event(
            "toast",
            {
                "type": "success",
                "title": "Captured — Downloading Natively",
                "message": f"{dl_item.filename} — browser closed, downloading directly in AetherDL.",
            },
        )

    def _promote_completed_stream(
        self,
        guid: str,
        download_id: str,
        part_path: Path,
        target_path: Path,
        *,
        session_seq: int | None = None,
    ) -> None:
        raw_part_s = str(part_path)
        base_part = Path(raw_part_s[:-11]) if raw_part_s.endswith(".crdownload") else part_path
        cr_cand = Path(f"{base_part}.crdownload")
        eff_part = base_part
        if not eff_part.exists() and cr_cand.exists():
            # On Windows, Edge/Chrome SmartScreen/Defender finalizes `<guid>.crdownload -> <guid>` asynchronously
            wait_deadline = time.monotonic() + 3.0
            while time.monotonic() < wait_deadline:
                if eff_part.exists() or not cr_cand.exists():
                    break
                time.sleep(0.03)
            if not eff_part.exists() and cr_cand.exists():
                eff_part = cr_cand
        self.bridge.downloader.finish_webkit_download(download_id, eff_part, target_path)
        with self._lock:
            st_done = self._live_downloads.pop(guid, None)
            done_seq = session_seq if session_seq is not None else (int((st_done or {}).get("session_seq") or 0) or None)
            empty = not any(x.get("handoff_mode") == "browser" for x in self._live_downloads.values())
        if empty and done_seq is not None:
            self.close_window(force=False, expected_session_seq=done_seq)

    def _handle_download_begin(self, cap_state: dict[str, Any]) -> None:
        final_url = cap_state["final_url"]
        exported = self._export_cookies()
        cookie_hdr = _cookie_header_for_url(exported, final_url)
        extra_headers: dict[str, str] = {"User-Agent": self._user_agent}
        if cap_state["referer"]:
            extra_headers["Referer"] = cap_state["referer"]
        if cookie_hdr:
            extra_headers["Cookie"] = cookie_hdr

        prem_mc = bool(getattr(self.bridge.settings, "premium_multi_chunk", False))
        keep_browser = should_keep_browser_stream(
            cap_state["orig_url"], final_url, premium_multi_chunk=prem_mc
        )
        probe_info: dict[str, Any] | None = None
        if not keep_browser:
            try:
                probe_info = _probe_with_optional_proxy(
                    final_url,
                    extra_headers=extra_headers,
                    user_agent=self._user_agent,
                    proxy_url=str(cap_state.get("proxy_url") or ""),
                )
            except Exception:
                probe_info = None

        with self._lock:
            if cap_state["cancelled"]:
                return
            finished_early = bool(cap_state["finished_early"])
            if not keep_browser and not finished_early and should_handoff_to_http(probe_info):
                cap_state["handoff_mode"] = "http"
                route_mode = "http"
            else:
                cap_state["handoff_mode"] = "browser"
                route_mode = "browser"

        if route_mode == "http" and probe_info is not None:
            resolved_url = str(probe_info.get("resolved_url") or final_url)
            if resolved_url != final_url:
                refreshed_ck = _cookie_header_for_url(exported, resolved_url)
                if refreshed_ck:
                    extra_headers["Cookie"] = refreshed_ck
                else:
                    extra_headers.pop("Cookie", None)
            cap_fname = str(cap_state.get("filename") or "").strip()
            cap_is_generic = not cap_fname or cap_fname.lower() in ("capture_download", "download")
            probe_fname = str(probe_info.get("filename") or "").strip()
            best_name = (
                probe_fname
                if (probe_info.get("has_content_disposition") or cap_is_generic) and probe_fname
                else (cap_fname or probe_fname)
            )
            dl_item = _make_capture_download_item(
                cap_state,
                engine="http",
                resolved_url=resolved_url,
                filename=sanitize_filename(best_name or "capture_download"),
                size_bytes=max(int(probe_info.get("content_length") or 0), cap_state["total_bytes"]),
                supports_range=bool(probe_info.get("supports_range")),
                extra_headers=extra_headers,
                quality_label="Captured",
                auto_extract=self.bridge.settings.auto_extract,
            )
            with self._lock:
                ws = self._ws
                self._live_downloads.pop(cap_state["id"], None)
            if ws is not None and not ws._closed:
                try:
                    ws.call("Browser.cancelDownload", {"guid": cap_state["id"]}, timeout=2.0)
                except Exception:
                    pass
            pp: Path | None = cap_state.get("part_path")
            if pp:
                for cand in (Path(pp), Path(f"{pp}.crdownload")):
                    if cand.exists():
                        try:
                            cand.unlink()
                        except OSError:
                            pass
            self.bridge.on_capture_completed(
                cap_state["grabbed_id"],
                cap_state["replace_download_id"],
            )
            self.bridge.downloader.enqueue_items([dl_item])
            threading.Thread(
                target=self.close_window,
                kwargs={
                    "force": False,
                    "skip_cookie_export": True,
                    "expected_session_seq": int(cap_state.get("session_seq") or 0) or None,
                },
                name="aether-cdp-close-handoff",
                daemon=True,
            ).start()
            self.bridge.emit_event(
                "toast",
                {
                    "type": "success",
                    "title": "Captured & Downloading",
                    "message": f"{dl_item.filename} handed off to multi-chunk engine.",
                },
            )
            return

        # Keep streaming inside real Chromium session (strict TLS / single-use token / non-range / finished early)
        with self._lock:
            if cap_state.get("cancelled"):
                return
            init_total = int(cap_state["total_bytes"])
            init_done = int(cap_state["bytes_received"])
            early_fail = str(cap_state.get("failed_early") or "")
        if probe_info is not None and not probe_info.get("is_html") and int(probe_info.get("status_code") or 500) < 400:
            p_len = int(probe_info.get("content_length") or 0)
            if p_len > init_total:
                init_total = p_len
            cap_fname = str(cap_state.get("filename") or "").strip()
            cap_is_generic = not cap_fname or cap_fname.lower() in ("capture_download", "download")
            probe_fname = str(probe_info.get("filename") or "").strip()
            if (probe_info.get("has_content_disposition") or cap_is_generic) and probe_fname:
                cap_state["filename"] = sanitize_filename(probe_fname, cap_fname or "capture_download")
        if early_fail:
            self.bridge.emit_event(
                "toast",
                {
                    "type": "error",
                    "title": "Capture Download Failed",
                    "message": early_fail,
                },
            )
            return
        dl_item = _make_capture_download_item(
            cap_state,
            engine="webkit",
            resolved_url=final_url,
            filename=cap_state["filename"],
            size_bytes=init_total,
            supports_range=False,
            extra_headers=extra_headers,
            quality_label=f"{self._browser_short_name} Stream",
            auto_extract=self.bridge.settings.auto_extract,
        )
        registered = self.bridge.downloader.register_webkit_download(
            dl_item,
            lambda gid=cap_state["id"]: self._cancel_browser_download(gid),
        )
        with self._lock:
            cap_state["dl_item"] = registered
            cap_state["target_path"] = Path(registered.save_dir) / registered.filename
            done_bytes = int(cap_state["bytes_received"])
            tot_bytes = int(cap_state["total_bytes"])
            failed_msg = str(cap_state.get("failed_early") or "")
            promote_now = bool(not failed_msg and cap_state["finished_early"] and not cap_state.get("promoted"))
            if promote_now:
                cap_state["promoted"] = True
            part_now = Path(cap_state.get("early_file_path") or cap_state["part_path"])
            target_now = Path(cap_state["target_path"])

        if failed_msg:
            self.bridge.downloader.fail_webkit_download(registered.id, failed_msg)
            return

        if done_bytes > 0 or tot_bytes > 0:
            self.bridge.downloader.update_webkit_progress(registered.id, done_bytes, tot_bytes, 0.0)

        self.bridge.on_capture_completed(
            cap_state["grabbed_id"],
            cap_state["replace_download_id"],
        )

        cap_seq = int(cap_state.get("session_seq") or 0) or None
        if promote_now:
            self._promote_completed_stream(cap_state["id"], registered.id, part_now, target_now, session_seq=cap_seq)
        else:
            self._minimize_window(expected_session_seq=cap_seq)
            self.bridge.emit_event(
                "toast",
                {
                    "type": "info",
                    "title": f"Captured ({self._browser_short_name} Stream)",
                    "message": f"Downloading {registered.filename} via {self._browser_short_name} session.",
                },
            )

    def _cancel_browser_download(self, guid: str) -> None:
        with self._lock:
            st = self._live_downloads.get(guid)
            if st:
                st["cancelled"] = True
            ws = self._ws
        if ws is not None and not ws._closed:
            try:
                ws.send("Browser.cancelDownload", {"guid": guid})
            except Exception:
                pass

    def close_window(
        self,
        force: bool = True,
        *,
        skip_cookie_export: bool = False,
        expected_session_seq: int | None = None,
    ) -> None:
        with self._launch_lock:
            with self._lock:
                if expected_session_seq is not None and self._session_seq != expected_session_seq:
                    return
                has_active = any(
                    st.get("handoff_mode") in ("browser", "probing") and not st.get("cancelled")
                    for st in self._live_downloads.values()
                )
                if not force and has_active:
                    return
                ws = self._ws
            if not skip_cookie_export:
                self._export_cookies()
            with self._lock:
                if expected_session_seq is not None and self._session_seq != expected_session_seq:
                    return
                has_active = any(
                    st.get("handoff_mode") in ("browser", "probing") and not st.get("cancelled")
                    for st in self._live_downloads.values()
                )
                if not force and has_active:
                    return
                if self._ws is not ws:
                    return
            if ws is not None and not ws._closed:
                try:
                    ws.call("Browser.close", {}, timeout=1.5)
                except Exception:
                    pass
            self._terminate_proc(expected_ws=ws)

    def clear_session_data(self) -> None:
        self.close_window(force=True)
        root = _chromium_capture_root()
        for ep in root.glob("profile-*"):
            if ep.is_dir() or ep.is_symlink():
                _safe_rmtree(ep)
        for sub in ("profile", "staging"):
            target = root / sub
            if target.exists():
                _safe_rmtree(target)
            target.mkdir(parents=True, exist_ok=True)
            if os.name != "nt" and sys.platform != "win32":
                try:
                    target.chmod(0o700)
                except OSError:
                    pass


class CaptureSessionManager:
    """Manages one persistent WebKit NetworkSession + capture window + automatic download handoff."""

    def __init__(self, parent_window: Any, bridge: "Bridge") -> None:
        self.parent_window = parent_window
        self.bridge = bridge
        self._session: Any = None
        self._window_session: Any = None
        self._active_webkit_session: Any = None
        self._window: AetherCaptureWindow | None = None
        self._context: dict[str, str] = {}
        self._live_downloads: dict[str, dict[str, Any]] = {}
        self._lock = threading.RLock()
        self._hidden_mode = False
        self._use_chromium_on_reveal = False
        self._skip_preintercept = False
        self._active_route_spec: Any = None
        self._active_proxy_manager: Any = None
        self._active_chromium_endpoint: tuple[str, str, str] | None = None
        self._session_seq = 0
        self._chromium_launch_count = 0
        self._reveal_timer_id: Any = None
        self._settle_timer_id: Any = None
        self._flow_timer_id: Any = None
        self._human_gate_notified_seq = -1
        self._cooldown_notified_seq = -1
        self._countdown_last_val: int | None = None
        self._countdown_same_ticks = 0
        self._countdown_stall_revealed_seq = -1
        self._stuck_ticks = 0
        self._blank_ticks = 0
        self._stuck_revealed_seq = -1
        self._last_observed_url = ""
        self._shut_down = False
        self._ephemeral_sessions: dict[str, Any] = {}
        self._chromium = ChromiumCaptureManager(bridge)

    _MAX_EPHEMERAL_SESSIONS = 8

    def shutdown(self) -> None:
        """Tear down WebKit capture window, timers, cached proxy sessions and the Chromium CDP browser."""
        self._shut_down = True
        self._cancel_hidden_timers()
        self._cancel_flow_timer()
        try:
            self._close_webkit_window()
        except Exception:
            pass
        try:
            self._chromium.shutdown()
        except Exception:
            pass
        with self._lock:
            self._ephemeral_sessions.clear()
            self._live_downloads.clear()
        self._active_webkit_session = None

    def _run_on_ui(self, fn: Callable[[], Any]) -> None:
        """Schedule `fn` on the UI main thread via GLib (Linux) or Bridge._run_on_ui (Windows/headless)."""
        if GLib is not None and sys.platform != "win32":
            GLib.idle_add(lambda: (fn(), False)[1])
            return
        bridge_ui = getattr(self.bridge, "_run_on_ui", None)
        if callable(bridge_ui) and not (
            hasattr(bridge_ui, "_mock_name") and getattr(bridge_ui, "side_effect", None) is None
        ):
            bridge_ui(fn)
            return
        fn()

    def _schedule_timer_ms(self, delay_ms: int, fn: Callable[[], Any], *, repeat: bool = False) -> Any:
        if GLib is not None and sys.platform != "win32":
            return GLib.timeout_add(delay_ms, fn)
        cancelled = [False]
        holder: list[threading.Timer | None] = [None]

        def _tick() -> None:
            if cancelled[0] or self._shut_down:
                return
            keep_going = False
            try:
                keep_going = bool(fn())
            except Exception:
                keep_going = False
            if repeat and keep_going and not cancelled[0] and not self._shut_down:
                nxt = threading.Timer(max(0.01, delay_ms / 1000.0), _tick)
                nxt.daemon = True
                holder[0] = nxt
                nxt.start()

        t = threading.Timer(max(0.01, delay_ms / 1000.0), _tick)
        t.daemon = True
        holder[0] = t
        t.start()
        return (cancelled, holder)

    @staticmethod
    def _cancel_timer_handle(handle: Any) -> None:
        if handle is None:
            return
        if isinstance(handle, tuple) and len(handle) == 2:
            cancelled, holder = handle
            if isinstance(cancelled, list) and cancelled:
                cancelled[0] = True
            if isinstance(holder, list) and holder and holder[0] is not None:
                try:
                    holder[0].cancel()
                except Exception:
                    pass
            return
        if GLib is not None:
            try:
                GLib.source_remove(handle)
            except Exception:
                pass

    def _cancel_hidden_timers(self) -> None:
        for attr in ("_reveal_timer_id", "_settle_timer_id"):
            tid = getattr(self, attr, None)
            if tid is not None:
                self._cancel_timer_handle(tid)
                setattr(self, attr, None)

    def _cancel_flow_timer(self) -> None:
        tid = self._flow_timer_id
        self._flow_timer_id = None
        if tid is not None:
            self._cancel_timer_handle(tid)

    def _configure_webkit_network_session(self, session: Any) -> Any:
        try:
            if hasattr(session, "set_itp_enabled"):
                session.set_itp_enabled(False)
        except Exception:
            pass
        try:
            cm = session.get_cookie_manager()
            if cm is not None and hasattr(WebKit, "CookieAcceptPolicy"):
                cm.set_accept_policy(WebKit.CookieAcceptPolicy.ALWAYS)
        except Exception:
            pass
        session.connect("download-started", self._on_download_started)
        return session

    def _ensure_session(self) -> Any:
        if self._session is None:
            data_dir, cache_dir = _session_dirs()
            self._session = WebKit.NetworkSession.new(data_dir, cache_dir)
            self._configure_webkit_network_session(self._session)
        return self._session

    def _build_webkit_session_for_route(self, route_spec: Any = None) -> Any:
        proxy_uri = _webkit_proxy_uri_from_route(route_spec)
        if proxy_uri and WebKit is not None:
            # Reuse one ephemeral NetworkSession per exact proxy endpoint+credentials so a re-opened capture
            # on the same route keeps its Cloudflare/hoster verification cookies (and its window).
            with self._lock:
                cached = self._ephemeral_sessions.get(proxy_uri)
            if cached is not None:
                return cached
            ephemeral = WebKit.NetworkSession.new_ephemeral()
            ps = WebKit.NetworkProxySettings.new(
                proxy_uri,
                ["localhost", "127.0.0.1", "::1"],
            )
            ephemeral.set_proxy_settings(WebKit.NetworkProxyMode.CUSTOM, ps)
            self._configure_webkit_network_session(ephemeral)
            with self._lock:
                while len(self._ephemeral_sessions) >= self._MAX_EPHEMERAL_SESSIONS:
                    self._ephemeral_sessions.pop(next(iter(self._ephemeral_sessions)), None)
                self._ephemeral_sessions[proxy_uri] = ephemeral
            return ephemeral
        return self._ensure_session()

    @property
    def _chromium_launching(self) -> bool:
        with self._lock:
            return self._chromium_launch_count > 0

    def is_window_open(self) -> bool:
        return (
            (self._window is not None and (self._window.is_visible() or self._hidden_mode))
            or self._chromium.is_running()
            or self._chromium_launching
        )

    def _is_auto_advance_enabled(self) -> bool:
        val = getattr(getattr(self.bridge, "settings", None), "capture_auto_advance", True)
        return val if isinstance(val, bool) else True

    def _start_webkit_flow_assistant(self, expected_seq: int, *, unwrap_mode: bool = False) -> None:
        self._cancel_flow_timer()
        if unwrap_mode or not _has_webkit_gtk() or not self._is_auto_advance_enabled():
            return
        self._flow_timer_id = self._schedule_timer_ms(
            1200,
            lambda seq=expected_seq: self._run_webkit_flow_tick(seq),
            repeat=True,
        )

    def _run_webkit_flow_tick(self, expected_seq: int) -> bool:
        with self._lock:
            if self._session_seq != expected_seq or bool(self._live_downloads):
                self._flow_timer_id = None
                return False
            win = self._window
        if win is None or getattr(win, "_unwrap_mode", False) or not self._is_auto_advance_enabled():
            self._flow_timer_id = None
            if win is not None and not getattr(win, "_unwrap_mode", False) and not self._is_auto_advance_enabled():
                if self._hidden_mode:
                    self._reveal_hidden_window()
            return False
        win.run_flow_probe(lambda raw, seq=expected_seq: self._handle_webkit_flow_probe_result(raw, seq))
        return True

    def _build_webkit_cooldown_snapshot(self, expected_seq: int) -> dict[str, Any]:
        with self._lock:
            ctx = dict(self._context or {})
            win = self._window
            skip_pre = bool(self._skip_preintercept)
        cur_url = (win.current_uri() if win is not None else "") or ctx.get("orig_url", "")
        return {
            "orig_url": ctx.get("orig_url", ""),
            "current_url": cur_url,
            "save_dir": ctx.get("save_dir", ""),
            "grabbed_id": ctx.get("grabbed_id", ""),
            "replace_download_id": ctx.get("replace_download_id", ""),
            "route_id": ctx.get("route_id", "direct") or "direct",
            "route_label": _sanitize_route_label(ctx.get("route_label", "")),
            "skip_preintercept": skip_pre,
            "session_seq": expected_seq,
        }

    def _handle_webkit_flow_probe_result(self, raw_json: str, expected_seq: int) -> None:
        try:
            data = json.loads(raw_json) if raw_json else {}
        except Exception:
            return
        if not isinstance(data, dict):
            return
        state = str(data.get("state") or "")
        reason = str(data.get("reason") or "")
        page_url = str(data.get("url") or "")
        with self._lock:
            if self._session_seq != expected_seq or bool(self._live_downloads):
                return
            win = self._window
            if page_url and page_url != self._last_observed_url:
                self._last_observed_url = page_url
                self._stuck_ticks = 0
        if win is None:
            return

        if state in ("clicked", "cdp_click"):
            with self._lock:
                self._countdown_last_val = None
                self._countdown_same_ticks = 0
                self._stuck_ticks = 0
            return

        if state == "human_gate":
            need_toast = False
            with self._lock:
                self._countdown_last_val = None
                self._countdown_same_ticks = 0
                self._stuck_ticks = 0
                if self._human_gate_notified_seq != expected_seq:
                    self._human_gate_notified_seq = expected_seq
                    need_toast = True
            win.set_banner_text(HUMAN_GATE_BANNER_TEXT)
            if self._hidden_mode:
                self._reveal_hidden_window()
            elif need_toast or not win.is_visible():
                win.present()
            if need_toast:
                self.bridge.emit_event(
                    "toast",
                    {
                        "type": "info",
                        "title": "Human Verification Required",
                        "message": HUMAN_GATE_BANNER_TEXT,
                    },
                )
            return

        if state == "cooldown":
            fire_hook = False
            with self._lock:
                self._countdown_last_val = None
                self._countdown_same_ticks = 0
                self._stuck_ticks = 0
                if self._cooldown_notified_seq != expected_seq:
                    self._cooldown_notified_seq = expected_seq
                    fire_hook = True
            if fire_hook:
                self._cancel_flow_timer()
                host_key = str(data.get("host_key") or "")
                wait_seconds = max(1, int(data.get("wait_seconds") or 1800))
                message = str(data.get("message") or "Host free download cooldown active")
                win.set_banner_text(
                    f"Host cooldown detected ({message}) — AetherDL is recording cooldown & checking alternate routes…"
                )
                snap = self._build_webkit_cooldown_snapshot(expected_seq)
                cb = getattr(self.bridge, "on_capture_cooldown", None)
                if callable(cb):
                    try:
                        cb(snap, host_key, wait_seconds, message)
                    except Exception:
                        pass
            return

        if state == "countdown":
            secs = max(0, int(data.get("seconds") or 0))
            if secs > 0:
                win.set_banner_text(
                    f"Host timer active ({secs}s remaining) — AetherDL will advance automatically…"
                )
            reveal_stall = False
            with self._lock:
                self._stuck_ticks = 0
                if self._countdown_last_val == secs:
                    self._countdown_same_ticks += 1
                else:
                    self._countdown_last_val = secs
                    self._countdown_same_ticks = 1
                if (
                    self._countdown_same_ticks >= 3
                    and self._countdown_stall_revealed_seq != expected_seq
                ):
                    reveal_stall = True
            if reveal_stall:
                if self._hidden_mode:
                    with self._lock:
                        self._countdown_stall_revealed_seq = expected_seq
                    self._reveal_hidden_window()
                elif not win.is_visible():
                    with self._lock:
                        self._countdown_stall_revealed_seq = expected_seq
                    win.present()
            return

        reveal_stuck = False
        with self._lock:
            self._countdown_last_val = None
            self._countdown_same_ticks = 0
            if state in ("idle", "already_clicked"):
                if reason == "blank_page":
                    self._blank_ticks += 1
                    if self._blank_ticks > 4:
                        self._stuck_ticks += 1
                else:
                    self._stuck_ticks += 1
                if self._stuck_ticks >= 7 and self._stuck_revealed_seq != expected_seq:
                    reveal_stuck = True

        if reveal_stuck and (self._hidden_mode or not win.is_visible()):
            with self._lock:
                self._stuck_revealed_seq = expected_seq
            if self._hidden_mode:
                self._reveal_hidden_window()
            else:
                win.present()
            if hasattr(self.bridge, "emit_event"):
                self.bridge.emit_event(
                    "toast",
                    {
                        "type": "info",
                        "title": "Manual Browser Step Needed",
                        "message": "Automatic capture could not find the next button — complete the step in the browser window.",
                    },
                )

    def _open_webkit_window(
        self,
        url: str,
        *,
        effective_hidden: bool,
        effective_unwrap: bool,
        chromium_spec: dict[str, Any] | None,
        route_spec: Any = None,
    ) -> None:
        if not _has_webkit_gtk() or self._shut_down:
            return
        session = self._build_webkit_session_for_route(route_spec)
        self._active_webkit_session = session
        if self._window is not None and self._window_session is not session:
            old_win = self._window
            self._window = None
            self._window_session = None
            try:
                old_win.close()
            except Exception:
                pass
        if self._window is None:
            win_holder: list[AetherCaptureWindow | None] = [None]
            new_win = AetherCaptureWindow(
                self.parent_window,
                session,
                on_close=lambda h=win_holder: self._on_window_closed(h[0]),
                on_load_finished=self._on_capture_load_finished,
                on_unwrapped_url=self._on_unwrapped_url,
                on_manual_navigate=self._on_manual_navigate,
            )
            win_holder[0] = new_win
            self._window = new_win
            self._window_session = session
        self._window.load_url(url, unwrap_mode=effective_unwrap)
        eff_hid = bool(
            effective_hidden
            and not effective_unwrap
            and self._is_auto_advance_enabled()
            and should_use_hidden_first(url)
        )
        if eff_hid:
            self._hidden_mode = True
            self._use_chromium_on_reveal = chromium_spec is not None
        else:
            self._hidden_mode = False
            self._use_chromium_on_reveal = False
            self._window.present()
        with self._lock:
            cur_seq = self._session_seq
        self._start_webkit_flow_assistant(cur_seq, unwrap_mode=effective_unwrap)

    def _launch_chromium_async(
        self,
        url: str,
        chromium_spec: dict[str, Any],
        *,
        save_dir: str,
        grabbed_id: str,
        replace_download_id: str,
        hidden_first: bool = False,
        unwrap_mode: bool = False,
        skip_preintercept: bool = False,
        route_spec: Any = None,
        proxy_manager: Any = None,
        chromium_proxy_endpoint: tuple[str, str, str] | None = None,
    ) -> None:
        with self._lock:
            self._chromium_launch_count += 1

        def _worker() -> None:
            try:
                self._chromium.open_url(
                    url,
                    chromium_spec,
                    save_dir=save_dir,
                    grabbed_id=grabbed_id,
                    replace_download_id=replace_download_id,
                    hidden_first=hidden_first,
                    unwrap_mode=unwrap_mode,
                    skip_preintercept=skip_preintercept,
                    route_spec=route_spec,
                    proxy_manager=proxy_manager,
                    chromium_proxy_endpoint=chromium_proxy_endpoint,
                )
            except Exception as exc:
                # Graceful fallback to in-app WebKitGTK on Linux if system Chromium fails to launch
                # or has an active download stream running on a different proxy route; on Windows, emit a toast.
                if _has_webkit_gtk() and not self._shut_down:
                    self._run_on_ui(
                        lambda: self._open_webkit_window(
                            url,
                            effective_hidden=hidden_first,
                            effective_unwrap=unwrap_mode,
                            chromium_spec=None,
                            route_spec=route_spec,
                        )
                    )
                elif not self._shut_down and hasattr(self.bridge, "emit_event"):
                    self.bridge.emit_event(
                        "toast",
                        {
                            "type": "error",
                            "title": "Capture Browser Failed",
                            "message": str(exc)[:220] or "Failed to launch system Chromium/Edge capture browser.",
                        },
                    )
            finally:
                with self._lock:
                    self._chromium_launch_count = max(0, self._chromium_launch_count - 1)

        threading.Thread(target=_worker, name="aether-cdp-launch", daemon=True).start()

    def _active_chromium_spec(self) -> dict[str, Any] | None:
        pref = getattr(self.bridge.settings, "capture_browser", "auto")
        info = detect_capture_browsers(pref)
        active_id = str(info.get("active_browser") or "webkit")
        if active_id == "webkit":
            return None
        for b in info.get("browsers") or []:
            if b.get("id") == active_id and b.get("available"):
                return b
        return None

    def open_url(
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
        proxy_manager: Any = None,
        chromium_proxy_endpoint: tuple[str, str, str] | None = None,
    ) -> None:
        if self._shut_down:
            return
        self._cancel_hidden_timers()
        self._cancel_flow_timer()
        webkit_ok = _has_webkit_gtk()
        effective_unwrap = bool(unwrap_mode or is_ad_shortener_host(url))
        want_hidden = bool(
            hidden_first
            and not effective_unwrap
            and self._is_auto_advance_enabled()
            and should_use_hidden_first(url)
        )
        chromium_spec = self._active_chromium_spec()
        eff_save_dir = save_dir or self.bridge.settings.download_dir
        self._skip_preintercept = bool(skip_preintercept)
        route_meta = _extract_route_meta(route_spec)
        with self._lock:
            self._session_seq += 1
            self._active_route_spec = route_spec
            self._active_proxy_manager = proxy_manager
            self._active_chromium_endpoint = chromium_proxy_endpoint
            self._countdown_last_val = None
            self._countdown_same_ticks = 0
            self._stuck_ticks = 0
            self._blank_ticks = 0
            self._last_observed_url = ""
            self._context = {
                "orig_url": url,
                "save_dir": eff_save_dir,
                "grabbed_id": grabbed_id,
                "replace_download_id": replace_download_id,
                "route_id": route_meta["route_id"],
                "route_label": route_meta["route_label"],
                "proxy_url": route_meta["proxy_url"],
            }

        chromium_busy_other_route = (
            chromium_spec is not None
            and self._chromium.would_conflict_active_stream(
                route_spec,
                proxy_manager=proxy_manager,
                chromium_proxy_endpoint=chromium_proxy_endpoint,
            )
        )

        if not webkit_ok:
            if chromium_spec is None:
                if hasattr(self.bridge, "emit_event"):
                    self.bridge.emit_event(
                        "toast",
                        {
                            "type": "error",
                            "title": "No Capture Browser Detected",
                            "message": "Install Microsoft Edge, Google Chrome, or Brave to use interactive browser capture.",
                        },
                    )
                return
            if chromium_busy_other_route:
                if hasattr(self.bridge, "emit_event"):
                    self.bridge.emit_event(
                        "toast",
                        {
                            "type": "warning",
                            "title": "Capture Browser Busy",
                            "message": "Wait for the active browser download stream to finish before switching proxy routes.",
                        },
                    )
                return
            self._hidden_mode = False
            self._use_chromium_on_reveal = False
            self._launch_chromium_async(
                url,
                chromium_spec,
                save_dir=eff_save_dir,
                grabbed_id=grabbed_id,
                replace_download_id=replace_download_id,
                hidden_first=want_hidden,
                unwrap_mode=effective_unwrap,
                skip_preintercept=skip_preintercept,
                route_spec=route_spec,
                proxy_manager=proxy_manager,
                chromium_proxy_endpoint=chromium_proxy_endpoint,
            )
            return

        if chromium_spec is not None and not chromium_busy_other_route:
            if self._window is not None:
                old_win = self._window
                self._window = None
                self._window_session = None
                try:
                    old_win.close()
                except Exception:
                    pass
            self._hidden_mode = False
            self._use_chromium_on_reveal = False
            self._launch_chromium_async(
                url,
                chromium_spec,
                save_dir=eff_save_dir,
                grabbed_id=grabbed_id,
                replace_download_id=replace_download_id,
                hidden_first=want_hidden,
                unwrap_mode=effective_unwrap,
                skip_preintercept=skip_preintercept,
                route_spec=route_spec,
                proxy_manager=proxy_manager,
                chromium_proxy_endpoint=chromium_proxy_endpoint,
            )
            return

        self._open_webkit_window(
            url,
            effective_hidden=want_hidden,
            effective_unwrap=effective_unwrap,
            chromium_spec=None if chromium_busy_other_route else chromium_spec,
            route_spec=route_spec,
        )

    def _on_manual_navigate(self, url: str) -> None:
        is_unwrap = is_ad_shortener_host(url)
        with self._lock:
            self._session_seq += 1
            cur_seq = self._session_seq
            self._countdown_last_val = None
            self._countdown_same_ticks = 0
            self._context["orig_url"] = url
            self._context["grabbed_id"] = ""
            self._context["replace_download_id"] = ""
        self._start_webkit_flow_assistant(cur_seq, unwrap_mode=is_unwrap)

    def _on_unwrapped_url(self, final_url: str) -> None:
        self._cancel_flow_timer()
        with self._lock:
            grabbed_id = self._context.get("grabbed_id", "")
            orig_u = self._context.get("orig_url", "")
        if self._chromium.is_running():
            with self._chromium._lock:
                cur_seq = self._chromium._session_seq
            threading.Thread(
                target=self._chromium.close_window,
                kwargs={"force": False, "expected_session_seq": cur_seq},
                name="aether-cdp-close",
                daemon=True,
            ).start()
        if self._window is not None:
            fired = [False]

            def _after_cookies() -> None:
                if fired[0]:
                    return
                fired[0] = True
                self._run_on_ui(self._close_webkit_window)
                self.bridge.on_capture_unwrapped(grabbed_id, final_url)

            self._export_session_cookies(
                self._window.current_uri() or orig_u,
                on_done=_after_cookies,
                session=self._window_session,
            )
            return
        self.bridge.on_capture_unwrapped(grabbed_id, final_url)

    def _on_capture_load_finished(self) -> None:
        if not self._hidden_mode or self._window is None:
            return
        if self._is_auto_advance_enabled() and not getattr(self._window, "_unwrap_mode", False):
            return
        if self._settle_timer_id is not None:
            self._cancel_timer_handle(self._settle_timer_id)
        self._settle_timer_id = self._schedule_timer_ms(450, self._run_hidden_probe_once)

    def _run_hidden_probe_once(self) -> bool:
        self._settle_timer_id = None
        if not self._hidden_mode or self._window is None:
            return False
        self._window.run_hidden_probe(self._handle_hidden_probe_result)
        return False

    def _handle_hidden_probe_result(self, raw_json: str) -> None:
        if not self._hidden_mode:
            return
        action = classify_hidden_probe_action(raw_json)
        if action == "reveal":
            self._reveal_hidden_window()
            return
        if action == "wait_download":
            if self._reveal_timer_id is not None:
                self._cancel_timer_handle(self._reveal_timer_id)
            self._reveal_timer_id = self._schedule_timer_ms(3500, self._reveal_hidden_window)
            return
        if self._reveal_timer_id is not None:
            self._cancel_timer_handle(self._reveal_timer_id)
        self._reveal_timer_id = self._schedule_timer_ms(1500, self._reveal_hidden_window)

    def _reveal_hidden_window(self) -> bool:
        self._cancel_hidden_timers()
        self._hidden_mode = False
        use_chrom = self._use_chromium_on_reveal
        self._use_chromium_on_reveal = False
        if use_chrom:
            chromium_spec = self._active_chromium_spec()
            url = (
                (self._window.current_uri() if self._window is not None else "")
                or self._context.get("orig_url", "")
            )
            with self._lock:
                r_spec = self._active_route_spec
                r_pm = self._active_proxy_manager
                r_ep = self._active_chromium_endpoint
            if (
                chromium_spec is not None
                and url
                and not self._chromium.would_conflict_active_stream(
                    r_spec,
                    proxy_manager=r_pm,
                    chromium_proxy_endpoint=r_ep,
                )
            ):
                self._cancel_flow_timer()
                if self._window is not None:
                    old_win = self._window
                    self._window = None
                    self._window_session = None
                    try:
                        old_win.close()
                    except Exception:
                        pass
                self._launch_chromium_async(
                    url,
                    chromium_spec,
                    save_dir=self._context.get("save_dir", ""),
                    grabbed_id=self._context.get("grabbed_id", ""),
                    replace_download_id=self._context.get("replace_download_id", ""),
                    unwrap_mode=False,
                    skip_preintercept=self._skip_preintercept,
                    route_spec=r_spec,
                    proxy_manager=r_pm,
                    chromium_proxy_endpoint=r_ep,
                )
                return False
        if self._window is not None:
            self._window.present()
        return False

    @staticmethod
    def _webkit_cookie_to_dict(c: Any) -> dict[str, Any]:
        cname = c.get_name() if hasattr(c, "get_name") else getattr(c, "name", "")
        cval = c.get_value() if hasattr(c, "get_value") else getattr(c, "value", "")
        exp_obj = c.get_expires() if hasattr(c, "get_expires") else None
        exp_ts = 0
        if exp_obj is not None and hasattr(exp_obj, "to_unix"):
            try:
                exp_ts = int(exp_obj.to_unix())
            except Exception:
                exp_ts = 0
        return {
            "domain": str((c.get_domain() if hasattr(c, "get_domain") else getattr(c, "domain", "")) or ""),
            "path": str((c.get_path() if hasattr(c, "get_path") else getattr(c, "path", "/")) or "/"),
            "name": str(cname or ""),
            "value": str(cval or ""),
            "secure": bool(c.get_secure()) if hasattr(c, "get_secure") else bool(getattr(c, "secure", False)),
            "http_only": bool(c.get_http_only()) if hasattr(c, "get_http_only") else bool(getattr(c, "http_only", False)),
            "expires": exp_ts,
        }

    def _export_session_cookies(self, uri: str, on_done: Any = None, *, session: Any = None) -> None:
        eff_session = session or self._window_session or self._active_webkit_session or self._session
        if WebKit is None or eff_session is None:
            if on_done is not None:
                try:
                    on_done()
                except Exception:
                    pass
            return
        done_flag = [False]
        timer_id: list[Any] = [None]

        def _finish_once() -> bool:
            if done_flag[0]:
                return False
            done_flag[0] = True
            tid = timer_id[0]
            timer_id[0] = None
            if tid is not None:
                self._cancel_timer_handle(tid)
            if on_done is not None:
                try:
                    on_done()
                except Exception:
                    pass
            return False

        try:
            cookie_mgr = eff_session.get_cookie_manager()
            use_get_all = bool(
                hasattr(cookie_mgr, "get_all_cookies")
                and hasattr(cookie_mgr, "get_all_cookies_finish")
                and not hasattr(cookie_mgr, "_mock_name")
            )
            if not use_get_all and (not uri or uri.startswith("about:")):
                _finish_once()
                return
            _keep_alive = (eff_session, cookie_mgr)

            def _on_all_cookies(cm: Any, res: Any) -> None:
                _ = _keep_alive
                try:
                    raw_cookies = (
                        cm.get_all_cookies_finish(res)
                        if use_get_all
                        else cm.get_cookies_finish(res)
                    ) or []
                    exported = [
                        d for c in raw_cookies if (d := self._webkit_cookie_to_dict(c))["name"]
                    ]
                    if exported:
                        save_capture_cookies(exported)
                except Exception:
                    pass
                _finish_once()

            if on_done is not None:
                timer_id[0] = self._schedule_timer_ms(1200, _finish_once)
            if use_get_all:
                cookie_mgr.get_all_cookies(None, _on_all_cookies)
            else:
                cookie_mgr.get_cookies(uri, None, _on_all_cookies)
        except Exception:
            _finish_once()

    def _on_window_closed(self, closed_window: Any = None) -> None:
        if closed_window is not None and self._window is not closed_window:
            return
        win = self._window
        sess = self._window_session
        self._window = None
        self._window_session = None
        self._cancel_hidden_timers()
        self._cancel_flow_timer()
        self._hidden_mode = False
        if win is not None:
            self._export_session_cookies(
                win.current_uri() or self._context.get("orig_url", ""),
                session=sess,
            )

    def _close_webkit_window(self) -> None:
        """Close ONLY the WebKitGTK capture window without touching an unrelated Chromium session."""
        win = self._window
        sess = self._window_session
        self._window = None
        self._window_session = None
        self._cancel_hidden_timers()
        self._cancel_flow_timer()
        self._hidden_mode = False
        self._use_chromium_on_reveal = False
        if win is not None:
            self._export_session_cookies(
                win.current_uri() or self._context.get("orig_url", ""),
                session=sess,
            )
            win.close()

    def close_window(self, force: bool = False) -> None:
        self._close_webkit_window()
        if force:
            self._chromium.close_window(force=True)
        elif self._chromium.is_running():
            with self._chromium._lock:
                cur_seq = self._chromium._session_seq
            threading.Thread(
                target=self._chromium.close_window,
                kwargs={"force": False, "expected_session_seq": cur_seq},
                name="aether-cdp-close",
                daemon=True,
            ).start()

    def clear_session_data(self, on_done: Any = None) -> None:
        clear_capture_cookies()
        state_lock = threading.Lock()
        extra_sessions: list[Any] = []
        has_wk_sessions = WebKit is not None
        if has_wk_sessions:
            with self._lock:
                cands = [*self._ephemeral_sessions.values(), self._window_session, self._active_webkit_session]
                # Drop cached proxy sessions so the next capture starts from a pristine ephemeral jar
                self._ephemeral_sessions.clear()
            seen_ids: set[int] = set()
            for s in cands:
                if s is None or s is self._session or id(s) in seen_ids:
                    continue
                seen_ids.add(id(s))
                extra_sessions.append(s)
        pending = [(2 + len(extra_sessions)) if has_wk_sessions else 1]

        def _finish_one() -> None:
            done_all = False
            with state_lock:
                pending[0] -= 1
                done_all = pending[0] <= 0
            if done_all and on_done:
                self._run_on_ui(on_done)

        def _clear_chromium() -> None:
            try:
                self._chromium.clear_session_data()
            except Exception:
                pass
            _finish_one()

        threading.Thread(target=_clear_chromium, name="aether-cdp-clear", daemon=True).start()
        if not has_wk_sessions:
            return
        session = self._ensure_session()
        wdm = session.get_website_data_manager()

        def _finished(_wdm: Any, res: Any) -> None:
            try:
                _wdm.clear_finish(res)
            except Exception:
                pass
            _finish_one()

        for extra in extra_sessions:
            try:
                extra.get_website_data_manager().clear(WebKit.WebsiteDataTypes.ALL, 0, None, _finished)
            except Exception:
                _finish_one()
        wdm.clear(WebKit.WebsiteDataTypes.ALL, 0, None, _finished)

    def _on_download_started(self, _session: Any, wk_dl: Any) -> None:
        self._cancel_hidden_timers()
        self._cancel_flow_timer()
        self._hidden_mode = False
        ctx = dict(self._context or {})
        cap_id = uuid.uuid4().hex[:10]
        referer = self._window.current_uri() if self._window is not None else ctx.get("orig_url", "")
        cap_state: dict[str, Any] = {
            "id": cap_id,
            "wk_dl": wk_dl,
            "wk_session": _session,
            "orig_url": ctx.get("orig_url", "") or referer,
            "save_dir": Path(ctx.get("save_dir") or self.bridge.settings.download_dir),
            "grabbed_id": ctx.get("grabbed_id", ""),
            "replace_download_id": ctx.get("replace_download_id", ""),
            "route_id": ctx.get("route_id", "direct") or "direct",
            "route_label": ctx.get("route_label", ""),
            "proxy_url": ctx.get("proxy_url", ""),
            "referer": referer,
            "final_url": "",
            "filename": "",
            "mime": "",
            "total_bytes": 0,
            "part_path": None,
            "target_path": None,
            "handoff_mode": "probing",
            "finished_early": False,
            "promoted": False,
            "cancelled": False,
            "bytes_received": 0,
            "speed_window": [],
            "dl_item": None,
        }
        with self._lock:
            self._live_downloads[cap_id] = cap_state

        wk_dl.connect("decide-destination", lambda dl, suggested: self._on_decide_destination(cap_state, dl, suggested))
        wk_dl.connect("received-data", lambda dl, length: self._on_received_data(cap_state, length))
        wk_dl.connect("finished", lambda dl: self._on_finished(cap_state))
        wk_dl.connect("failed", lambda dl, err: self._on_failed(cap_state, err))

    def _on_decide_destination(self, cap_state: dict[str, Any], wk_dl: Any, suggested: str) -> bool:
        resp = wk_dl.get_response()
        req = wk_dl.get_request()
        final_url = (resp.get_uri() if resp else None) or (req.get_uri() if req else None) or cap_state["orig_url"]
        total_bytes = int(resp.get_content_length() or 0) if resp else 0
        mime = str(resp.get_mime_type() or "") if resp else ""
        sugg = suggested or (resp.get_suggested_filename() if resp else "") or filename_from_url(final_url, mime)
        fname = sanitize_filename(sugg, "capture_download")

        save_dir: Path = cap_state["save_dir"]
        save_dir.mkdir(parents=True, exist_ok=True)
        target_path = save_dir / fname
        part_path = save_dir / f"{fname}.{cap_state['id']}.aetherpart"

        cap_state["final_url"] = final_url
        cap_state["filename"] = fname
        cap_state["mime"] = mime
        cap_state["total_bytes"] = total_bytes
        cap_state["target_path"] = target_path
        cap_state["part_path"] = part_path

        wk_dl.set_allow_overwrite(True)
        wk_dl.set_destination(str(part_path))

        wk_ua = self._window.effective_user_agent() if self._window is not None else USER_AGENT

        # Fetch WebKit cookies asynchronously, then decide fast HTTP handoff vs live WebKit stream
        eff_session = cap_state.get("wk_session") or self._window_session or self._active_webkit_session or self._ensure_session()
        cookie_mgr = eff_session.get_cookie_manager()
        use_get_all = bool(
            hasattr(cookie_mgr, "get_all_cookies")
            and hasattr(cookie_mgr, "get_all_cookies_finish")
            and not hasattr(cookie_mgr, "_mock_name")
        )
        _keep_alive = (eff_session, cookie_mgr)

        def _on_cookies(cm: Any, res: Any) -> None:
            _ = _keep_alive
            cookie_hdr = ""
            exported: list[dict[str, Any]] = []
            try:
                cookies = (
                    cm.get_all_cookies_finish(res)
                    if use_get_all
                    else cm.get_cookies_finish(res)
                ) or []
                exported = [
                    d for c in cookies if (d := self._webkit_cookie_to_dict(c))["name"]
                ]
                if exported:
                    save_capture_cookies(exported)
                    cookie_hdr = _cookie_header_for_url(exported, final_url)
                    if not cookie_hdr and not use_get_all and any(not d["domain"] for d in exported):
                        cookie_hdr = "; ".join(f"{d['name']}={d['value']}" for d in exported)
            except Exception:
                cookie_hdr = ""
            if not use_get_all and cap_state.get("referer"):
                self._export_session_cookies(cap_state["referer"], session=eff_session)

            threading.Thread(
                target=self._probe_and_route,
                args=(cap_state, cookie_hdr, wk_ua, exported),
                name=f"aether-cap-probe-{cap_state['id']}",
                daemon=True,
            ).start()

        if use_get_all:
            cookie_mgr.get_all_cookies(None, _on_cookies)
        else:
            cookie_mgr.get_cookies(final_url, None, _on_cookies)
        return True

    def _probe_and_route(
        self,
        cap_state: dict[str, Any],
        cookie_header: str,
        user_agent: str = USER_AGENT,
        exported_cookies: list[dict[str, Any]] | None = None,
    ) -> None:
        final_url = cap_state["final_url"]
        eff_ua = user_agent or USER_AGENT
        extra_headers: dict[str, str] = {"User-Agent": eff_ua}
        if cap_state["referer"]:
            extra_headers["Referer"] = cap_state["referer"]
        if cookie_header:
            extra_headers["Cookie"] = cookie_header

        prem_mc = bool(getattr(self.bridge.settings, "premium_multi_chunk", False))
        keep_browser = should_keep_browser_stream(
            cap_state["orig_url"], final_url, premium_multi_chunk=prem_mc
        )
        probe_info: dict[str, Any] | None = None
        if not keep_browser:
            try:
                probe_info = _probe_with_optional_proxy(
                    final_url,
                    extra_headers=extra_headers,
                    user_agent=eff_ua,
                    proxy_url=str(cap_state.get("proxy_url") or ""),
                )
            except Exception:
                probe_info = None

        with self._lock:
            if cap_state["cancelled"]:
                return
            finished_early = cap_state["finished_early"]
            if not keep_browser and not finished_early and should_handoff_to_http(probe_info):
                cap_state["handoff_mode"] = "http"
                route_mode = "http"
            else:
                cap_state["handoff_mode"] = "webkit"
                route_mode = "webkit"

        if route_mode == "http" and probe_info is not None:
            resolved_url = str(probe_info.get("resolved_url") or final_url)
            if resolved_url != final_url:
                if exported_cookies is not None:
                    refreshed_ck = _cookie_header_for_url(exported_cookies, resolved_url)
                    if refreshed_ck:
                        extra_headers["Cookie"] = refreshed_ck
                    else:
                        extra_headers.pop("Cookie", None)
                else:
                    downgraded = (
                        urlparse(final_url).scheme.lower() == "https"
                        and urlparse(resolved_url).scheme.lower() != "https"
                    )
                    if downgraded or not _same_host_family(
                        _registrable_domain(urlparse(resolved_url).hostname or ""),
                        _registrable_domain(urlparse(final_url).hostname or ""),
                    ):
                        extra_headers.pop("Cookie", None)
            cap_fname = str(cap_state.get("filename") or "").strip()
            cap_is_generic = not cap_fname or cap_fname.lower() in ("capture_download", "download")
            probe_fname = str(probe_info.get("filename") or "").strip()
            best_name = (
                probe_fname
                if (probe_info.get("has_content_disposition") or cap_is_generic) and probe_fname
                else (cap_fname or probe_fname)
            )
            dl_item = self._build_download_item(
                cap_state,
                engine="http",
                resolved_url=resolved_url,
                filename=sanitize_filename(best_name or "capture_download"),
                size_bytes=max(int(probe_info.get("content_length") or 0), cap_state["total_bytes"]),
                supports_range=bool(probe_info.get("supports_range")),
                extra_headers=extra_headers,
            )

            def _do_http_handoff() -> bool:
                try:
                    cap_state["wk_dl"].cancel()
                except Exception:
                    pass
                pp: Path | None = cap_state.get("part_path")
                if pp and pp.exists():
                    try:
                        pp.unlink()
                    except OSError:
                        pass
                with self._lock:
                    self._live_downloads.pop(cap_state["id"], None)
                self._close_webkit_window()
                self.bridge.on_capture_completed(
                    cap_state["grabbed_id"],
                    cap_state["replace_download_id"],
                )
                self.bridge.downloader.enqueue_items([dl_item])
                self.bridge.emit_event(
                    "toast",
                    {
                        "type": "success",
                        "title": "Captured & Downloading",
                        "message": f"{dl_item.filename} handed off to multi-chunk engine.",
                    },
                )
                return False

            self._run_on_ui(_do_http_handoff)
            return

        # Keep live WebKit.Download streaming (CDN requires browser TLS/session, single-use, or finished early)
        dl_item = self._build_download_item(
            cap_state,
            engine="webkit",
            resolved_url=final_url,
            filename=cap_state["filename"],
            size_bytes=cap_state["total_bytes"],
            supports_range=False,
            extra_headers=extra_headers,
        )

        def _cancel_webkit() -> None:
            with self._lock:
                cap_state["cancelled"] = True
            self._run_on_ui(cap_state["wk_dl"].cancel)

        with self._lock:
            if cap_state.get("cancelled"):
                return
            pre_fail = str(cap_state.get("failed_early") or "")
        if pre_fail:
            self.bridge.emit_event(
                "toast",
                {
                    "type": "error",
                    "title": "Capture Download Failed",
                    "message": pre_fail,
                },
            )
            return
        registered = self.bridge.downloader.register_webkit_download(dl_item, _cancel_webkit)
        with self._lock:
            cap_state["dl_item"] = registered
            cap_state["target_path"] = Path(registered.save_dir) / registered.filename
            done_bytes = int(cap_state["bytes_received"])
            tot_bytes = int(cap_state["total_bytes"])
            early_err = str(cap_state.get("failed_early") or "")
            promote_now = bool(not early_err and cap_state["finished_early"] and not cap_state.get("promoted"))
            if promote_now:
                cap_state["promoted"] = True

        if early_err:
            self.bridge.downloader.fail_webkit_download(registered.id, early_err)
            return

        if done_bytes > 0 or tot_bytes > 0:
            self.bridge.downloader.update_webkit_progress(registered.id, done_bytes, tot_bytes, 0.0)

        def _finish_ui_switch() -> bool:
            self._close_webkit_window()
            self.bridge.on_capture_completed(
                cap_state["grabbed_id"],
                cap_state["replace_download_id"],
            )
            if promote_now:
                self.bridge.downloader.finish_webkit_download(
                    registered.id,
                    cap_state["part_path"],
                    cap_state["target_path"],
                )
                with self._lock:
                    self._live_downloads.pop(cap_state["id"], None)
            else:
                self.bridge.emit_event(
                    "toast",
                    {
                        "type": "info",
                        "title": "Captured (In-App Stream)",
                        "message": f"Downloading {registered.filename} directly via WebKit session.",
                    },
                )
            return False

        self._run_on_ui(_finish_ui_switch)

    _probe_and_handoff = _probe_and_route

    def _build_download_item(
        self,
        cap_state: dict[str, Any],
        *,
        engine: str,
        resolved_url: str,
        filename: str,
        size_bytes: int,
        supports_range: bool,
        extra_headers: dict[str, str],
    ) -> DownloadItem:
        return _make_capture_download_item(
            cap_state,
            engine=engine,
            resolved_url=resolved_url,
            filename=filename,
            size_bytes=size_bytes,
            supports_range=supports_range,
            extra_headers=extra_headers,
            quality_label="Captured" if engine == "http" else "WebKit Stream",
            auto_extract=self.bridge.settings.auto_extract,
        )

    def _on_received_data(self, cap_state: dict[str, Any], data_length: int) -> None:
        now = time.monotonic()
        with self._lock:
            cap_state["bytes_received"] += int(data_length)
            win: list[tuple[float, int]] = cap_state["speed_window"]
            win.append((now, int(data_length)))
            cutoff = now - 2.0
            while win and win[0][0] < cutoff:
                win.pop(0)
            span = max(0.25, min(2.0, now - win[0][0])) if len(win) > 1 else 0.5
            bps = sum(b for _, b in win) / span
            mode = cap_state.get("handoff_mode")
            dl_item: DownloadItem | None = cap_state.get("dl_item")
            done_b = int(cap_state["bytes_received"])
            tot_b = int(cap_state["total_bytes"])

        if mode == "webkit" and dl_item is not None:
            self.bridge.downloader.update_webkit_progress(
                dl_item.id,
                done_b,
                tot_b,
                bps,
            )

    def _on_finished(self, cap_state: dict[str, Any]) -> None:
        with self._lock:
            cap_state["finished_early"] = True
            mode = cap_state["handoff_mode"]
        if mode == "http":
            pp: Path | None = cap_state.get("part_path")
            if pp and pp.exists():
                try:
                    pp.unlink()
                except OSError:
                    pass
            with self._lock:
                self._live_downloads.pop(cap_state["id"], None)
            return
        if mode == "webkit":
            dl_item: DownloadItem | None = None
            should_promote = False
            with self._lock:
                dl_item = cap_state.get("dl_item")
                if dl_item is not None and not cap_state.get("promoted"):
                    cap_state["promoted"] = True
                    should_promote = True
                part_path = cap_state["part_path"]
                target_path = cap_state["target_path"]
                self._live_downloads.pop(cap_state["id"], None)
            if should_promote and dl_item is not None:
                self.bridge.downloader.finish_webkit_download(
                    dl_item.id,
                    part_path,
                    target_path,
                )

    def _on_failed(self, cap_state: dict[str, Any], error: Any) -> None:
        with self._lock:
            mode = cap_state["handoff_mode"]
            cancelled = cap_state["cancelled"]
            cap_state["failed_early"] = str(error)
            self._live_downloads.pop(cap_state["id"], None)

        pp: Path | None = cap_state.get("part_path")
        if pp and pp.exists():
            try:
                pp.unlink()
            except OSError:
                pass

        if cancelled or mode == "http":
            return

        dl_item: DownloadItem | None = cap_state.get("dl_item")
        if mode == "webkit" and dl_item is not None:
            self.bridge.downloader.fail_webkit_download(dl_item.id, str(error))
