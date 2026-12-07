# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""In-app WebKitGTK 6.0 verification browser & automatic download interceptor."""

from __future__ import annotations

import base64
import ipaddress
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import threading
import time
import uuid
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qsl, unquote, urlparse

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
except Exception:  # pragma: no cover - headless fallback when GTK display/typelibs are absent
    Gio = None  # type: ignore[assignment]
    GLib = None  # type: ignore[assignment]
    Gtk = None  # type: ignore[assignment]
    WebKit = None  # type: ignore[assignment]


def should_handoff_to_http(probe_info: dict[str, Any] | None) -> bool:
    """Decide whether a captured download can safely hand off to the 16-chunk HTTP engine."""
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
        raw_name = Path(unquote(p.path or "")).name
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
    """Return False when a URL requires visible rendering (Cloudflare/CAPTCHA/shorteners); True only for plain JS pages."""
    if not url:
        return False
    if is_ad_shortener_host(url) or is_debrid_only_host(url):
        return False
    low_err = (error_text or "").lower()
    vis_markers = (
        "cloudflare",
        "captcha",
        "turnstile",
        "human",
        "anti-bot",
        "sign-in",
        "sign in",
        "quota",
        "redirect",
        "verification",
    )
    if any(m in low_err for m in vis_markers):
        return False
    host = (urlparse(url).hostname or "").lower()
    if any(
        h in host
        for h in (
            "workupload.com",
            "buzzheavier.com",
            "1fichier.com",
            "krakenfiles.com",
            "drive.google.com",
            "rapidgator.net",
            "rg.to",
            "nitroflare.com",
            "turbobit.net",
            "katfile.com",
            "ddownload.com",
            "mexashare.com",
        )
    ):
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


def _find_browser_binary(names: tuple[str, ...]) -> str | None:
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
    if not shutil.which("flatpak"):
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
    """Detect available real Chromium browsers (native/Flatpak) and built-in WebKitGTK."""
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

    webkit_avail = bool(WebKit is not None and Gtk is not None)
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

    best_browser = next((s["id"] for s in specs if s["available"]), "webkit")
    avail_ids = {s["id"] for s in specs if s["available"]}
    active_browser = pref if (pref != "auto" and pref in avail_ids) else best_browser

    for s in specs:
        s["recommended"] = s["id"] == best_browser
        s["active"] = s["id"] == active_browser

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
    return DownloadItem(
        url=orig_url,
        resolved_url=resolved_url,
        filename=filename,
        package_name=_friendly_package_name(orig_url, resolved_url, hkey),
        save_dir=str(cap_state["save_dir"]),
        engine=engine,
        format_id="best",
        quality_label=quality_label,
        category=infer_category(filename, cap_state.get("mime", "")),
        total_bytes=int(size_bytes),
        supports_range=supports_range,
        auto_extract=auto_extract,
        host_key=hkey,
        extra_headers=extra_headers,
        status="queued" if engine == "http" else "downloading",
    )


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
    'iframe[src*="challenges.cloudflare.com"],iframe[src*="turnstile"],iframe[src*="hcaptcha"],iframe[src*="recaptcha"],.cf-turnstile,.h-captcha,.g-recaptcha,#cf-challenge-running'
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

HIDDEN_PROBE_JS = """
(() => {
  const gateSelector = [
    'iframe[src*="challenges.cloudflare.com"]',
    'iframe[src*="turnstile"]',
    'iframe[src*="hcaptcha"]',
    'iframe[src*="recaptcha"]',
    '.cf-turnstile',
    '.h-captcha',
    '.g-recaptcha',
    '#cf-challenge-running',
    'input[type="password"]'
  ].join(',');
  if (document.querySelector(gateSelector)) {
    return JSON.stringify({ state: 'human_gate', reason: 'human_verification' });
  }
  const txt = ((document.title || '') + '\\n' + (document.body ? (document.body.innerText || '') : '').slice(0, 8000)).toLowerCase();
  const gatePhrases = [
    'verify you are human',
    'are you a human',
    'checking your browser',
    'just a moment',
    'complete the captcha',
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
  const prioritySelectors = [
    'a[hx-get*="/download"], button[hx-get*="/download"]',
    'a#download-btn, a#downloadButton, button#download-btn, button#downloadButton, a.download-btn, a[download], a#uc-download-link',
    'form#download-form button[type="submit"], form#download-form input[type="submit"]'
  ];
  for (const sel of prioritySelectors) {
    const nodes = document.querySelectorAll(sel);
    for (const el of nodes) {
      if (isVisible(el) && sameSite(el)) {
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
    if (labels.has(rawLabel) && isVisible(el) && sameSite(el)) {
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
        if self._on_manual_navigate is not None:
            try:
                self._on_manual_navigate(clean)
            except Exception:
                pass
        self.load_url(clean)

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
        opener = shutil.which("xdg-open") or shutil.which("gio")
        if not opener:
            return
        cmd = [opener, "open", uri] if Path(opener).name == "gio" else [opener, uri]
        try:
            subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        except Exception:
            pass

    def close(self) -> None:
        try:
            self.win.close()
        except Exception:
            pass


class _CdpWebSocket:
    """Minimal stdlib RFC 6455 WebSocket client for Chrome DevTools Protocol."""

    def __init__(self, ws_url: str, on_event: Any = None, on_disconnect: Any = None, timeout: float = 5.0) -> None:
        parsed = urlparse(ws_url)
        if not parsed.hostname or not parsed.port:
            raise ValueError(f"Invalid CDP WebSocket URL: {ws_url}")
        self._sock = socket.create_connection((parsed.hostname, parsed.port), timeout=timeout)
        self._sock.settimeout(timeout)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        handshake = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {parsed.hostname}:{parsed.port}\r\n"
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
    root = data_home() / "aether-dl" / "chromium-capture"
    prof = root / "profile"
    stage = root / "staging"
    for d in (root, prof, stage):
        d.mkdir(parents=True, exist_ok=True)
        try:
            d.chmod(0o700)
        except OSError:
            pass
    return root


def _free_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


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
        self._ephemeral_profile_dir: Path | None = None
        self._recent_requests: dict[str, tuple[str, str]] = {}
        self._context: dict[str, str] = {}
        self._session_seq = 0
        self._live_downloads: dict[str, dict[str, Any]] = {}
        self._staging_dir = _chromium_capture_root() / "staging"

    def is_running(self) -> bool:
        with self._lock:
            return (
                self._proc is not None
                and self._proc.poll() is None
                and self._ws is not None
                and not self._ws._closed
            )

    def _terminate_proc(self, expected_ws: _CdpWebSocket | None = None) -> None:
        with self._lock:
            if expected_ws is not None and self._ws is not expected_ws:
                return
            ws = self._ws
            proc = self._proc
            ephemeral = self._ephemeral_profile_dir
            self._ws = None
            self._proc = None
            self._ephemeral_profile_dir = None
            self._primary_target_id = ""
            self._primary_session_id = ""
            self._allowed_page_targets.clear()
        if ws is not None:
            ws.close()
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=2.0)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=1.0)
                except Exception:
                    pass
        if ephemeral is not None:
            shutil.rmtree(ephemeral, ignore_errors=True)

    @staticmethod
    def _is_chromium_profile_live(profile_dir: Path) -> bool:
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
                    shutil.rmtree(ep, ignore_errors=True)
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
        unwrap_mode: bool = False,
        skip_preintercept: bool = False,
    ) -> None:
        clean = url.strip()
        if clean and "://" not in clean and not clean.startswith(("about:", "data:", "blob:")):
            clean = "https://" + clean
        if not clean:
            raise ValueError("Empty URL")

        with self._launch_lock:
            root = _chromium_capture_root()
            profile_dir = root / "profile"
            staging_dir = root / "staging"
            self._prune_stale_staging(staging_dir)
            with self._lock:
                self._staging_dir = staging_dir
                self._browser_short_name = str(browser_spec.get("short_name") or "Chrome")
                self._context = {
                    "orig_url": clean,
                    "save_dir": save_dir or self.bridge.settings.download_dir,
                    "grabbed_id": grabbed_id,
                    "replace_download_id": replace_download_id,
                }
                self._unwrap_mode = bool(unwrap_mode)
                self._skip_preintercept = bool(skip_preintercept)
                self._preintercept_claimed = False
                self._session_seq += 1
                self._recent_requests.clear()
                self._current_url = clean

            if self.is_running():
                if self._navigate_existing(clean):
                    return
                self._terminate_proc()

            # Remove stale Chromium profile singleton locks left by prior crashes.
            # Evaluate liveness ONCE from SingletonLock before touching SingletonSocket/SingletonCookie.
            lock_path = profile_dir / "SingletonLock"
            profile_is_live = False
            if lock_path.is_symlink():
                try:
                    target = os.readlink(lock_path)
                    pid_str = target.rsplit("-", 1)[-1]
                    if pid_str.isdigit():
                        os.kill(int(pid_str), 0)
                        profile_is_live = True
                except (OSError, ValueError):
                    profile_is_live = False
            if not profile_is_live:
                for lock_name in ("SingletonLock", "SingletonSocket", "SingletonCookie"):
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
                # An orphaned Chromium still holds SingletonLock; use an isolated session profile
                # so CDP attaches reliably instead of Chromium exiting and downgrading to WebKitGTK.
                ephemeral_dir = root / f"profile-session-{cdp_port}"
                ephemeral_dir.mkdir(parents=True, exist_ok=True)
                try:
                    ephemeral_dir.chmod(0o700)
                except OSError:
                    pass
                launch_profile = ephemeral_dir

            chrome_args = [
                f"--user-data-dir={launch_profile}",
                f"--remote-debugging-port={cdp_port}",
                "--remote-debugging-address=127.0.0.1",
                "--no-first-run",
                "--no-default-browser-check",
                "--window-size=1040,760",
                *self._extra_args,
                "--app=about:blank",
            ]
            if browser_spec.get("kind") == "flatpak":
                fp_id = str(browser_spec.get("flatpak_id") or "")
                cmd = ["flatpak", "run", f"--filesystem={root}", fp_id, *chrome_args]
            else:
                base_cmd = list(browser_spec.get("command") or [])
                if not base_cmd:
                    if ephemeral_dir is not None:
                        shutil.rmtree(ephemeral_dir, ignore_errors=True)
                    raise RuntimeError("Missing browser executable")
                cmd = [*base_cmd, *chrome_args]

            try:
                proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
            except Exception:
                if ephemeral_dir is not None:
                    shutil.rmtree(ephemeral_dir, ignore_errors=True)
                raise

            def _reap_failed_proc() -> None:
                if proc.poll() is None:
                    try:
                        proc.terminate()
                        proc.wait(timeout=2.0)
                    except Exception:
                        try:
                            proc.kill()
                            proc.wait(timeout=1.0)
                        except Exception:
                            pass
                if ephemeral_dir is not None:
                    shutil.rmtree(ephemeral_dir, ignore_errors=True)

            ver_info: dict[str, Any] | None = None
            deadline = time.monotonic() + 10.0
            with httpx.Client(trust_env=False, timeout=0.5) as cdp_http:
                while time.monotonic() < deadline:
                    if proc.poll() is not None:
                        break
                    try:
                        r = cdp_http.get(f"http://127.0.0.1:{cdp_port}/json/version")
                        if r.status_code == 200:
                            ver_info = r.json()
                            break
                    except Exception:
                        time.sleep(0.05)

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

            try:
                ws.call(
                    "Browser.setDownloadBehavior",
                    {"behavior": "allowAndName", "downloadPath": str(staging_dir), "eventsEnabled": True},
                    timeout=4.0,
                )
                ws.call("Target.setDiscoverTargets", {"discover": True}, timeout=4.0)
                try:
                    ws.call(
                        "Fetch.enable",
                        {"patterns": [{"urlPattern": "*", "resourceType": "Document", "requestStage": "Request"}]},
                        timeout=4.0,
                    )
                except Exception:
                    pass
                t_res = ws.call("Target.getTargets", {}, timeout=3.0)
                for t in t_res.get("targetInfos") or []:
                    if t.get("type") == "page":
                        self._bind_primary_target(str(t.get("targetId") or ""))
                        break
                # Navigate only AFTER CDP download/fetch hooks are armed so fast 302s are never missed
                if not self._navigate_existing(clean):
                    created = ws.call("Target.createTarget", {"url": clean}, timeout=4.0)
                    new_tid = str((created or {}).get("targetId") or "")
                    if new_tid:
                        self._bind_primary_target(new_tid)
            except Exception as exc:
                self._terminate_proc()
                raise RuntimeError(f"Failed initializing Chromium CDP capture: {exc}") from exc

    def _bind_primary_target(self, target_id: str) -> None:
        if not target_id or not self._ws:
            return
        try:
            att = self._ws.call("Target.attachToTarget", {"targetId": target_id, "flatten": True}, timeout=3.0)
            sid = str(att.get("sessionId") or "")
            with self._lock:
                self._primary_target_id = target_id
                self._primary_session_id = sid
        except Exception:
            with self._lock:
                self._primary_target_id = target_id

    def _restore_and_focus_window(self, ws: Any, target_id: str, session_id: str) -> None:
        if target_id:
            try:
                win_info = ws.call("Browser.getWindowForTarget", {"targetId": target_id}, timeout=1.5)
                wid = win_info.get("windowId")
                if wid is not None:
                    ws.send("Browser.setWindowBounds", {"windowId": wid, "bounds": {"windowState": "normal"}})
            except Exception:
                pass
        if session_id:
            try:
                ws.send("Page.bringToFront", {}, session_id=session_id)
            except Exception:
                pass

    def _navigate_existing(self, url: str) -> bool:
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
                    self._restore_and_focus_window(ws, tid, sid)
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
                self._restore_and_focus_window(ws, new_tid, self._primary_session_id)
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
        if method in ("Target.targetCreated", "Target.targetInfoChanged"):
            tinfo = params.get("targetInfo") or {}
            if tinfo.get("type") != "page":
                return
            tid = str(tinfo.get("targetId") or "")
            turl = str(tinfo.get("url") or "")
            if not tid:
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
                        if ws is not None:
                            try:
                                ws.send("Target.closeTarget", {"targetId": tid})
                            except Exception:
                                pass
                    else:
                        with self._lock:
                            self._allowed_page_targets.add(tid)
                elif tid:
                    with self._lock:
                        self._allowed_page_targets.add(tid)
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
        self.bridge.downloader.finish_webkit_download(download_id, part_path, target_path)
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
                probe_info = probe_http(final_url, extra_headers=extra_headers, user_agent=self._user_agent)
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
                    "message": f"{dl_item.filename} handed off to 16-chunk engine.",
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
        for ep in root.glob("profile-session-*"):
            if ep.is_dir():
                shutil.rmtree(ep, ignore_errors=True)
        for sub in ("profile", "staging"):
            target = root / sub
            if target.exists():
                shutil.rmtree(target, ignore_errors=True)
            target.mkdir(parents=True, exist_ok=True)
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
        self._window: AetherCaptureWindow | None = None
        self._context: dict[str, str] = {}
        self._live_downloads: dict[str, dict[str, Any]] = {}
        self._lock = threading.RLock()
        self._hidden_mode = False
        self._use_chromium_on_reveal = False
        self._skip_preintercept = False
        self._chromium_launch_count = 0
        self._reveal_timer_id: int | None = None
        self._settle_timer_id: int | None = None
        self._chromium = ChromiumCaptureManager(bridge)

    def _cancel_hidden_timers(self) -> None:
        if GLib is None:
            self._reveal_timer_id = None
            self._settle_timer_id = None
            return
        for attr in ("_reveal_timer_id", "_settle_timer_id"):
            tid = getattr(self, attr, None)
            if tid is not None:
                try:
                    GLib.source_remove(tid)
                except Exception:
                    pass
                setattr(self, attr, None)

    def _ensure_session(self) -> Any:
        if self._session is None:
            data_dir, cache_dir = _session_dirs()
            self._session = WebKit.NetworkSession.new(data_dir, cache_dir)
            try:
                if hasattr(self._session, "set_itp_enabled"):
                    self._session.set_itp_enabled(False)
            except Exception:
                pass
            try:
                cm = self._session.get_cookie_manager()
                if cm is not None and hasattr(WebKit, "CookieAcceptPolicy"):
                    cm.set_accept_policy(WebKit.CookieAcceptPolicy.ALWAYS)
            except Exception:
                pass
            self._session.connect("download-started", self._on_download_started)
        return self._session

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

    def _open_webkit_window(
        self,
        url: str,
        *,
        effective_hidden: bool,
        effective_unwrap: bool,
        chromium_spec: dict[str, Any] | None,
    ) -> None:
        if WebKit is None or Gtk is None:
            return
        session = self._ensure_session()
        if self._window is None:
            self._window = AetherCaptureWindow(
                self.parent_window,
                session,
                on_close=self._on_window_closed,
                on_load_finished=self._on_capture_load_finished,
                on_unwrapped_url=self._on_unwrapped_url,
                on_manual_navigate=self._on_manual_navigate,
            )
        self._window.load_url(url, unwrap_mode=effective_unwrap)
        if effective_hidden and GLib is not None:
            self._hidden_mode = True
            self._use_chromium_on_reveal = chromium_spec is not None
            self._reveal_timer_id = GLib.timeout_add(5000, self._reveal_hidden_window)
        else:
            self._hidden_mode = False
            self._use_chromium_on_reveal = False
            self._window.present()

    def _launch_chromium_async(
        self,
        url: str,
        chromium_spec: dict[str, Any],
        *,
        save_dir: str,
        grabbed_id: str,
        replace_download_id: str,
        unwrap_mode: bool,
        skip_preintercept: bool = False,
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
                    unwrap_mode=unwrap_mode,
                    skip_preintercept=skip_preintercept,
                )
            except Exception:
                # Graceful fallback to in-app WebKitGTK if system Chromium fails to launch
                if GLib is not None:
                    GLib.idle_add(
                        lambda: self._open_webkit_window(
                            url,
                            effective_hidden=False,
                            effective_unwrap=unwrap_mode,
                            chromium_spec=None,
                        )
                        or False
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
    ) -> None:
        self._cancel_hidden_timers()
        effective_unwrap = bool(unwrap_mode or is_ad_shortener_host(url))
        effective_hidden = bool(hidden_first and not effective_unwrap and should_use_hidden_first(url))
        chromium_spec = self._active_chromium_spec()
        eff_save_dir = save_dir or self.bridge.settings.download_dir
        self._skip_preintercept = bool(skip_preintercept)
        with self._lock:
            self._context = {
                "orig_url": url,
                "save_dir": eff_save_dir,
                "grabbed_id": grabbed_id,
                "replace_download_id": replace_download_id,
            }

        if not effective_hidden and chromium_spec is not None:
            if self._window is not None:
                try:
                    self._window.close()
                except Exception:
                    pass
                self._window = None
            self._hidden_mode = False
            self._use_chromium_on_reveal = False
            self._launch_chromium_async(
                url,
                chromium_spec,
                save_dir=eff_save_dir,
                grabbed_id=grabbed_id,
                replace_download_id=replace_download_id,
                unwrap_mode=effective_unwrap,
                skip_preintercept=skip_preintercept,
            )
            return

        self._open_webkit_window(
            url,
            effective_hidden=effective_hidden,
            effective_unwrap=effective_unwrap,
            chromium_spec=chromium_spec,
        )

    def _on_manual_navigate(self, url: str) -> None:
        with self._lock:
            self._context["orig_url"] = url
            self._context["grabbed_id"] = ""
            self._context["replace_download_id"] = ""

    def _on_unwrapped_url(self, final_url: str) -> None:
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
                if GLib is not None:
                    GLib.idle_add(lambda: (self._close_webkit_window(), False)[1])
                else:
                    self._close_webkit_window()
                self.bridge.on_capture_unwrapped(grabbed_id, final_url)

            self._export_session_cookies(self._window.current_uri() or orig_u, on_done=_after_cookies)
            return
        self.bridge.on_capture_unwrapped(grabbed_id, final_url)

    def _on_capture_load_finished(self) -> None:
        if not self._hidden_mode or self._window is None or GLib is None:
            return
        if self._settle_timer_id is not None:
            try:
                GLib.source_remove(self._settle_timer_id)
            except Exception:
                pass
        self._settle_timer_id = GLib.timeout_add(450, self._run_hidden_probe_once)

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
            if GLib is not None:
                if self._reveal_timer_id is not None:
                    try:
                        GLib.source_remove(self._reveal_timer_id)
                    except Exception:
                        pass
                self._reveal_timer_id = GLib.timeout_add(3500, self._reveal_hidden_window)
            return
        if GLib is not None:
            if self._reveal_timer_id is not None:
                try:
                    GLib.source_remove(self._reveal_timer_id)
                except Exception:
                    pass
            self._reveal_timer_id = GLib.timeout_add(1500, self._reveal_hidden_window)
        else:
            self._reveal_hidden_window()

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
            if chromium_spec is not None and url:
                if self._window is not None:
                    try:
                        self._window.close()
                    except Exception:
                        pass
                    self._window = None
                self._launch_chromium_async(
                    url,
                    chromium_spec,
                    save_dir=self._context.get("save_dir", ""),
                    grabbed_id=self._context.get("grabbed_id", ""),
                    replace_download_id=self._context.get("replace_download_id", ""),
                    unwrap_mode=False,
                    skip_preintercept=self._skip_preintercept,
                )
                return False
        if self._window is not None:
            self._window.present()
        return False

    def _export_session_cookies(self, uri: str, on_done: Any = None) -> None:
        if WebKit is None or self._session is None or not uri:
            if on_done is not None:
                try:
                    on_done()
                except Exception:
                    pass
            return
        done_flag = [False]
        timer_id: list[int | None] = [None]

        def _finish_once() -> bool:
            if done_flag[0]:
                return False
            done_flag[0] = True
            tid = timer_id[0]
            timer_id[0] = None
            if tid is not None and GLib is not None:
                try:
                    GLib.source_remove(tid)
                except Exception:
                    pass
            if on_done is not None:
                try:
                    on_done()
                except Exception:
                    pass
            return False

        try:
            cookie_mgr = self._session.get_cookie_manager()

            def _on_all_cookies(cm: Any, res: Any) -> None:
                try:
                    raw_cookies = cm.get_cookies_finish(res) or []
                    exported: list[dict[str, Any]] = []
                    for c in raw_cookies:
                        exp_obj = c.get_expires() if hasattr(c, "get_expires") else None
                        exp_ts = 0
                        if exp_obj is not None and hasattr(exp_obj, "to_unix"):
                            try:
                                exp_ts = int(exp_obj.to_unix())
                            except Exception:
                                exp_ts = 0
                        exported.append(
                            {
                                "domain": c.get_domain() if hasattr(c, "get_domain") else "",
                                "path": c.get_path() if hasattr(c, "get_path") else "/",
                                "name": c.get_name() if hasattr(c, "get_name") else "",
                                "value": c.get_value() if hasattr(c, "get_value") else "",
                                "secure": bool(c.get_secure()) if hasattr(c, "get_secure") else False,
                                "http_only": bool(c.get_http_only()) if hasattr(c, "get_http_only") else False,
                                "expires": exp_ts,
                            }
                        )
                    if exported:
                        save_capture_cookies(exported)
                except Exception:
                    pass
                _finish_once()

            if on_done is not None and GLib is not None:
                timer_id[0] = GLib.timeout_add(450, _finish_once)
            cookie_mgr.get_cookies(uri, None, _on_all_cookies)
        except Exception:
            _finish_once()

    def _on_window_closed(self) -> None:
        self._cancel_hidden_timers()
        self._hidden_mode = False
        if self._window is not None:
            self._export_session_cookies(self._window.current_uri() or self._context.get("orig_url", ""))
        self._window = None

    def _close_webkit_window(self) -> None:
        """Close ONLY the WebKitGTK capture window without touching an unrelated Chromium session."""
        self._cancel_hidden_timers()
        self._hidden_mode = False
        self._use_chromium_on_reveal = False
        if self._window is not None:
            self._export_session_cookies(self._window.current_uri() or self._context.get("orig_url", ""))
            self._window.close()
            self._window = None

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
        pending = [2 if WebKit is not None else 1]

        def _finish_one() -> None:
            done_all = False
            with state_lock:
                pending[0] -= 1
                done_all = pending[0] <= 0
            if done_all and on_done:
                if GLib is not None:
                    GLib.idle_add(lambda: on_done() or False)
                else:
                    on_done()

        def _clear_chromium() -> None:
            try:
                self._chromium.clear_session_data()
            except Exception:
                pass
            _finish_one()

        threading.Thread(target=_clear_chromium, name="aether-cdp-clear", daemon=True).start()
        if WebKit is None:
            return
        session = self._ensure_session()
        wdm = session.get_website_data_manager()

        def _finished(_wdm: Any, res: Any) -> None:
            try:
                _wdm.clear_finish(res)
            except Exception:
                pass
            _finish_one()

        wdm.clear(WebKit.WebsiteDataTypes.ALL, 0, None, _finished)

    def _on_download_started(self, _session: Any, wk_dl: Any) -> None:
        self._cancel_hidden_timers()
        self._hidden_mode = False
        ctx = dict(self._context or {})
        cap_id = uuid.uuid4().hex[:10]
        referer = self._window.current_uri() if self._window is not None else ctx.get("orig_url", "")
        cap_state: dict[str, Any] = {
            "id": cap_id,
            "wk_dl": wk_dl,
            "orig_url": ctx.get("orig_url", "") or referer,
            "save_dir": Path(ctx.get("save_dir") or self.bridge.settings.download_dir),
            "grabbed_id": ctx.get("grabbed_id", ""),
            "replace_download_id": ctx.get("replace_download_id", ""),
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
        cookie_mgr = self._ensure_session().get_cookie_manager()

        def _on_cookies(cm: Any, res: Any) -> None:
            cookie_hdr = ""
            exported: list[dict[str, Any]] = []
            try:
                cookies = cm.get_cookies_finish(res) or []
                pairs = []
                for c in cookies:
                    cname = c.get_name() if hasattr(c, "get_name") else getattr(c, "name", "")
                    cval = c.get_value() if hasattr(c, "get_value") else getattr(c, "value", "")
                    if cname:
                        pairs.append(f"{cname}={cval}")
                        exp_obj = c.get_expires() if hasattr(c, "get_expires") else None
                        exp_ts = 0
                        if exp_obj is not None and hasattr(exp_obj, "to_unix"):
                            try:
                                exp_ts = int(exp_obj.to_unix())
                            except Exception:
                                exp_ts = 0
                        exported.append(
                            {
                                "domain": c.get_domain() if hasattr(c, "get_domain") else "",
                                "path": c.get_path() if hasattr(c, "get_path") else "/",
                                "name": cname,
                                "value": cval,
                                "secure": bool(c.get_secure()) if hasattr(c, "get_secure") else False,
                                "http_only": bool(c.get_http_only()) if hasattr(c, "get_http_only") else False,
                                "expires": exp_ts,
                            }
                        )
                if exported:
                    save_capture_cookies(exported)
                cookie_hdr = "; ".join(pairs)
            except Exception:
                cookie_hdr = ""
            if cap_state.get("referer"):
                self._export_session_cookies(cap_state["referer"])

            threading.Thread(
                target=self._probe_and_route,
                args=(cap_state, cookie_hdr, wk_ua, exported),
                name=f"aether-cap-probe-{cap_state['id']}",
                daemon=True,
            ).start()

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
                probe_info = probe_http(final_url, extra_headers=extra_headers, user_agent=eff_ua)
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
                        "message": f"{dl_item.filename} handed off to 16-chunk engine.",
                    },
                )
                return False

            GLib.idle_add(_do_http_handoff)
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
            GLib.idle_add(cap_state["wk_dl"].cancel)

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

        GLib.idle_add(_finish_ui_switch)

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
