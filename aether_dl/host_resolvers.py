# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Dedicated file-hosting resolvers for MEGA, MediaFire, Google Drive, GoFile, Pixeldrain, Archive.org, Krakenfiles, Workupload, FuckingFast, 1Fichier, Filebin/Catbox/0x0.st/AnonDrop/Uguu, GitHub/GitLab/Codeberg, SourceForge, Buzzheavier, Bunkr/CyberDrop, Dropbox, HuggingFace, OneDrive, Yandex Disk, pCloud, SwissTransfer, Modrinth, Qiwi.gg, VikingFile, Send.cm, Box, Mail.ru Cloud, DataNodes, Nextcloud/OwnCloud, and Debrid multi-hoster unrestriction."""

from __future__ import annotations

import base64
import contextvars
import copy
import html as html_lib
import http.cookiejar
import json
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlencode, urljoin, urlparse, urlunparse

import httpx
from bs4 import BeautifulSoup

from . import net_utils as _net_utils
from .debrid import DEBRID_ONLY_DOMAINS, is_debrid_only_host, unrestrict_link
from .mega_engine import MegaQuotaExceeded, resolve_mega_url
from .models import GrabbedItem
from .net_utils import (
    USER_AGENT,
    _cookie_scope_domain,
    detect_captcha_or_challenge,
    extract_probe_info,
    filename_from_url,
    infer_category,
    probe_http,
    sanitize_filename,
)
from .quotas import host_key_from_url


class HostCooldownDetected(RuntimeError):
    """Raised when a file host reports a free-tier wait timer or IP bandwidth cooldown."""

    def __init__(
        self,
        host_key: str,
        wait_seconds: int,
        message: str = "",
        exact: bool = True,
    ) -> None:
        self.host_key = str(host_key or "").strip().lower()
        self.wait_seconds = max(5, int(wait_seconds))
        self.exact = bool(exact)
        msg = message or f"{self.host_key or 'Host'} free download cooldown active (wait {self.wait_seconds}s)"
        self.message = msg
        super().__init__(msg)


_PROXY_CRED_RE = re.compile(
    r"((?:https?|socks5h?|socks4a?)://)([^\s'\"<>/?#]+:[^\s'\"<>/?#]*)@",
    re.IGNORECASE,
)
_SCRIPT_STYLE_RE = re.compile(r"<(script|style)\b[^>]*>.*?</\1>", re.IGNORECASE | re.DOTALL)
_BLOCK_TAG_RE = re.compile(
    r"</?(?:div|p|br|li|tr|td|th|h[1-6]|title|section|article|header|footer|table|form|blockquote|alert)\b[^>]*>",
    re.IGNORECASE,
)
_ANY_TAG_RE = re.compile(r"<[^>]+>")
_COOLDOWN_CUE_RE = re.compile(
    r"""(?:
        you\s+(?:must|have\s+to|need\s+to)\s+wait(?:\s+(?:at\s+least|up\s+to|another|for|about))?
        |please\s+wait(?:\s+(?:at\s+least|up\s+to|another|for|about))?
        |(?:^|[\n.!?:;]\s*|\bwarning\s*!?\s*[^.\n]{0,90}?)\bwait(?:\s+(?:at\s+least|up\s+to|another|for|about))?
        |(?:next\s+download|download\s+again|another\s+download)(?:\s+will\s+be\s+available|\s+is\s+available|\s+available)?\s+in
        |(?:cooldown|wait\s+time|waiting\s+time)(?:\s+timer)?(?:\s+is)?(?:\s+active)?\s*[:\-–—]?\s*(?:wait\s+)?
    )\s*:?\s*
    (?P<dur>
        (?:\d{1,2}:\d{2}:\d{2})
        |(?:\d+\s*(?:hours?|hrs?|hr|h|minutes?|mins?|min|m|seconds?|secs?|sec|s)\b
            (?:[\s,]+(?:and\s+)?\d+\s*(?:hours?|hrs?|hr|h|minutes?|mins?|min|m|seconds?|secs?|sec|s)\b){0,2})
    )""",
    re.IGNORECASE | re.VERBOSE,
)
_COOLDOWN_UNIT_RE = re.compile(
    r"(\d+)\s*(hours?|hrs?|hr|h|minutes?|mins?|min|m|seconds?|secs?|sec|s)\b",
    re.IGNORECASE,
)
_STRONG_COOLDOWN_CONTEXT_RE = re.compile(
    r"(?:until\s+(?:the\s+|your\s+)?next\s+download|between\s+(?:each\s+)?downloads?|you\s+(?:must|have\s+to)\s+wait|download[\s-]+limit|bandwidth[\s-]+limit|hourly\s+limit|daily\s+limit|cooldown)",
    re.IGNORECASE,
)


def _normalize_proxy_url(proxy_url: str | None) -> str | None:
    fn = getattr(_net_utils, "normalize_proxy_url", None)
    if callable(fn):
        return fn(proxy_url)
    clean = (proxy_url or "").strip()
    if not clean:
        return None
    if clean.lower().startswith("socks5://"):
        return "socks5h://" + clean[len("socks5://") :]
    return clean


def _is_loopback_url(url: str) -> bool:
    fn = getattr(_net_utils, "is_loopback_url", None)
    if callable(fn):
        return bool(fn(url))
    host = (urlparse(url or "").hostname or "").strip("[]").lower()
    return host in ("127.0.0.1", "::1", "localhost")


def _extract_proxy_secret_variants(proxy_url: str | None) -> list[str]:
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


def _redact_proxy_error(text: str, proxy_url: str | None = None) -> str:
    if not text:
        return text
    redacted = _PROXY_CRED_RE.sub(r"\1[REDACTED]@", str(text))
    for secret in _extract_proxy_secret_variants(proxy_url):
        redacted = redacted.replace(secret, "[REDACTED]")
    return redacted


_RESOLVER_LOCAL_ADDRESS: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "aether_resolver_local_address", default=None
)


def _make_resolver_client(
    *,
    proxy_url: str | None = None,
    local_address: str | None = None,
    target_url: str = "",
    **kwargs: Any,
) -> httpx.Client:
    """Create an httpx.Client using `proxy_url` or `local_address` (delegating to net_utils.make_http_client when present)."""
    eff_local = local_address if local_address is not None else _RESOLVER_LOCAL_ADDRESS.get()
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
    """Invoke module-level `probe_http` forwarding `proxy_url` / `local_address` safely across mocks and net_utils versions."""
    norm_proxy = _normalize_proxy_url(proxy_url)
    eff_local = str((local_address if local_address is not None else _RESOLVER_LOCAL_ADDRESS.get()) or "").strip() or None
    if norm_proxy or eff_local:
        extra_kw: dict[str, Any] = {}
        if norm_proxy:
            extra_kw["proxy_url"] = norm_proxy
        if eff_local:
            extra_kw["local_address"] = eff_local
        try:
            return probe_http(url, **extra_kw, **kwargs)  # type: ignore[call-arg]
        except TypeError as exc:
            if "proxy_url" not in str(exc) and "local_address" not in str(exc):
                raise
            if kwargs.get("client") is None:
                with _make_resolver_client(
                    proxy_url=norm_proxy,
                    local_address=eff_local,
                    target_url=url,
                    follow_redirects=True,
                    timeout=httpx.Timeout(12.0, connect=8.0),
                ) as tmp_cli:
                    return probe_http(url, **{**kwargs, "client": tmp_cli})
    return probe_http(url, **kwargs)


def _format_wait_duration(wait_seconds: int) -> str:
    rem = max(1, int(wait_seconds))
    hrs, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)
    parts: list[str] = []
    if hrs:
        parts.append(f"{hrs}h")
    if mins:
        parts.append(f"{mins}m")
    if secs and not hrs:
        parts.append(f"{secs}s")
    return " ".join(parts) or f"{wait_seconds}s"


def parse_host_cooldown_seconds(html_text: str, host_key: str = "") -> int | None:
    """Parse free-tier host wait timers (e.g. 'You must wait 45 minutes', 'Wait 1 hour 12 minutes') into seconds."""
    if not html_text:
        return None
    cleaned = _SCRIPT_STYLE_RE.sub(" ", html_text)
    cleaned = _BLOCK_TAG_RE.sub("\n", cleaned)
    cleaned = _ANY_TAG_RE.sub(" ", cleaned)
    cleaned = html_lib.unescape(cleaned)
    cleaned = re.sub(r"[ \t\r\f\v]+", " ", cleaned)
    cleaned = re.sub(r" *\n *", "\n", cleaned).strip()
    if not cleaned:
        return None

    has_strong_ctx = bool(_STRONG_COOLDOWN_CONTEXT_RE.search(cleaned)) or (
        (host_key or "").strip().lower() == "1fichier"
    )
    best_secs = 0
    for m in _COOLDOWN_CUE_RE.finditer(cleaned):
        dur_raw = m.group("dur").strip()
        total_s = 0
        if ":" in dur_raw:
            segs = [int(p) for p in dur_raw.split(":") if p.isdigit()]
            if len(segs) == 3:
                total_s = segs[0] * 3600 + segs[1] * 60 + segs[2]
            elif len(segs) == 2:
                total_s = segs[0] * 60 + segs[1]
        else:
            for um in _COOLDOWN_UNIT_RE.finditer(dur_raw):
                val = int(um.group(1))
                unit = um.group(2).lower()
                if unit.startswith("h"):
                    total_s += val * 3600
                elif unit.startswith("m"):
                    total_s += val * 60
                else:
                    total_s += val
        # Ignore tiny < 15s pre-download JS button countdowns unless explicit cooldown context is present
        if total_s >= 15 or (total_s > 0 and has_strong_ctx):
            if total_s > best_secs:
                best_secs = total_s
    return best_secs if best_secs > 0 else None


def _check_html_cooldown(
    html_text: str,
    host_key: str,
    host_label: str,
    *,
    raise_on_cooldown: bool = False,
) -> str | None:
    """Detect free-tier wait timers in HTML; raise HostCooldownDetected if requested, else return error text."""
    wait_s = parse_host_cooldown_seconds(html_text, host_key)
    if wait_s is not None and wait_s > 0:
        msg = (
            f"{host_label} free download cooldown active (wait {_format_wait_duration(wait_s)}) "
            "— retry later or use another route."
        )
        if raise_on_cooldown:
            raise HostCooldownDetected(host_key, wait_s, msg, exact=True)
        return msg
    return None

FILE_HOST_DOMAINS = (
    "mediafire.com",
    "drive.google.com",
    "docs.google.com",
    "drive.usercontent.google.com",
    "gofile.io",
    "pixeldrain.com",
    "archive.org",
    "krakenfiles.com",
    "workupload.com",
    "fuckingfast.co",
    "1fichier.com",
    "filebin.net",
    "catbox.moe",
    "litterbox.catbox.moe",
    "0x0.st",
    "transfer.sh",
    "sourceforge.net",
    "dropbox.com",
    "github.com",
    "gitlab.com",
    "codeberg.org",
    "huggingface.co",
    "buzzheavier.com",
    "bunkr.si",
    "bunkr.sk",
    "bunkr.cr",
    "bunkr.la",
    "bunkr.ph",
    "bunkr.black",
    "bunkr.red",
    "cyberdrop.me",
    "cyberdrop.cr",
    "onedrive.live.com",
    "1drv.ms",
    "mega.nz",
    "mega.co.nz",
    "disk.yandex.com",
    "disk.yandex.ru",
    "yadi.sk",
    "pcloud.link",
    "pcloud.com",
    "swisstransfer.com",
    "modrinth.com",
    "qiwi.gg",
    "vikingfile.com",
    "vik1ngf1le.online",
    "vikingf1le.us.to",
    "vikingfile.org",
    "send.cm",
    "send.now",
    "anondrop.net",
    "uguu.se",
    "pomf2.lain.la",
    "qu.ax",
    "bashupload.com",
    "temp.sh",
    "box.com",
    "cloud.mail.ru",
    "datanodes.to",
    *DEBRID_ONLY_DOMAINS,
)


def _is_viking_mirror(host: str) -> bool:
    return bool(re.search(r"(?:^|\.)vik[i1]ngf[i1]le\.", host))


def _is_bunkr_or_cyberdrop(host: str) -> bool:
    return bool(re.search(r"(?:^|\.)(?:bunkrr?|cyberdrop)\.[a-z]{2,}$", host))


_NEXTCLOUD_SHARE_PATH_RE = re.compile(r"^/(?:index\.php/)?s/[A-Za-z0-9]{8,}(?:/download)?/?$")
_NEXTCLOUD_CLOUD_HOST_HINT_RE = re.compile(
    r"(?:^|[.-])(?:nextcloud|owncloud|cloud|drive|files|share|nc)(?:[.-]|$)"
)


def _looks_like_nextcloud_url(parsed: Any) -> bool:
    path = parsed.path or ""
    if not _NEXTCLOUD_SHARE_PATH_RE.match(path):
        return False
    low_path = path.lower()
    if low_path.startswith("/index.php/s/") or low_path.rstrip("/").endswith("/download"):
        return True
    host = (parsed.hostname or "").lower()
    return bool(_NEXTCLOUD_CLOUD_HOST_HINT_RE.search(host))


def is_file_host(url: str) -> bool:
    """Return True when the URL belongs to a known dedicated file host or Nextcloud/OwnCloud share."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if any(host == dom or host.endswith(f".{dom}") for dom in FILE_HOST_DOMAINS):
        return True
    if _is_viking_mirror(host) or _is_bunkr_or_cyberdrop(host):
        return True
    if _looks_like_nextcloud_url(parsed):
        return True
    return False


def _make_direct_item(
    *,
    url: str,
    resolved_url: str,
    filename: str,
    package_name: str,
    size_bytes: int = 0,
    supports_range: bool = False,
    content_type: str = "",
    extra_headers: dict[str, str] | None = None,
    host_key: str = "",
) -> GrabbedItem:
    ext = Path(filename).suffix.lstrip(".")
    return GrabbedItem(
        url=url,
        resolved_url=resolved_url,
        filename=filename,
        package_name=package_name,
        size_bytes=size_bytes,
        engine="http",
        category=infer_category(filename, content_type),
        formats=[{"id": "best", "label": "Direct File", "ext": ext}],
        selected_format="best",
        supports_range=supports_range,
        extra_headers=dict(extra_headers or {}),
        host_key=host_key or host_key_from_url(url),
        status="ready",
    )


def _make_error_item(
    url: str,
    package_name: str,
    message: str,
    *,
    can_open_browser: bool | None = None,
) -> GrabbedItem:
    if can_open_browser is None:
        lower = message.lower()
        can_open_browser = any(
            kw in lower
            for kw in (
                "captcha",
                "turnstile",
                "cloudflare",
                "challenge",
                "cooldown",
                "browser",
                "wait",
                "anti-bot",
                "premium",
                "debrid",
                "403",
                "gated",
            )
        )
    return GrabbedItem(
        url=url,
        resolved_url=url,
        filename=filename_from_url(url),
        package_name=package_name,
        engine="http",
        category="other",
        selected=False,
        host_key=host_key_from_url(url),
        can_open_browser=bool(can_open_browser),
        status="error",
        error=message,
    )


def _browser_headers(referer: str = "") -> dict[str, str]:
    hdrs = {
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    }
    if referer:
        hdrs["Referer"] = referer
    return hdrs


def _safe_json(resp: httpx.Response) -> Any | None:
    """Parse JSON response safely, returning None instead of crashing on HTML challenge pages."""
    try:
        return resp.json()
    except Exception:
        return None


def _export_client_cookies(client: httpx.Client, target_url: str, *extra_hosts: str) -> str:
    """Extract matching Cookie header pairs from an httpx.Client cookie jar for target_url."""
    jar = getattr(getattr(client, "cookies", None), "jar", None)
    if jar is None:
        return ""
    parsed_target = urlparse(target_url)
    target_host = (parsed_target.hostname or "").lower()
    target_path = parsed_target.path or "/"
    target_is_https = parsed_target.scheme.lower() == "https"
    allowed_hosts = {h.lower().lstrip(".") for h in (target_host, *extra_hosts) if h}
    if not allowed_hosts:
        return ""
    now_ts = time.time()
    matched: list[tuple[int, int, str, str]] = []
    try:
        for c in jar:
            cname = str(getattr(c, "name", "") or "")
            if not cname:
                continue
            dom = str(getattr(c, "domain", "") or "").lstrip(".").lower()
            if not dom:
                continue
            if not any(h == dom or h.endswith(f".{dom}") for h in allowed_hosts):
                continue
            exp = getattr(c, "expires", None)
            if exp is not None and exp < now_ts:
                continue
            if getattr(c, "secure", False) and not target_is_https:
                continue
            cpath = str(getattr(c, "path", "/") or "/")
            if target_host and (target_host == dom or target_host.endswith(f".{dom}")):
                if cpath != "/" and not (
                    target_path == cpath or target_path.startswith(cpath.rstrip("/") + "/")
                ):
                    continue
            matched.append((len(cpath), len(dom), cname, str(getattr(c, "value", "") or "")))
    except Exception:
        return ""
    matched.sort(key=lambda item: (-item[0], -item[1]))
    pairs: list[str] = []
    seen: set[str] = set()
    for _plen, _dlen, cname, cval in matched:
        if cname in seen:
            continue
        seen.add(cname)
        pairs.append(f"{cname}={cval}")
    return "; ".join(pairs)


def _read_bounded_text(resp: httpx.Response, max_bytes: int = 4 * 1024 * 1024) -> str:
    """Read up to max_bytes from a streaming httpx.Response without OOMing on binary payloads."""
    chunks: list[bytes] = []
    total = 0
    try:
        for part in resp.iter_bytes(chunk_size=65536):
            if isinstance(part, (bytes, bytearray)):
                chunks.append(bytes(part))
                total += len(part)
                if total >= max_bytes:
                    break
    except Exception:
        pass
    if chunks:
        raw_enc = getattr(resp, "encoding", None)
        enc = raw_enc if isinstance(raw_enc, str) and raw_enc else "utf-8"
        return b"".join(chunks).decode(enc, errors="replace")
    if not isinstance(resp, httpx.Response):
        raw_text = getattr(resp, "text", None)
        if isinstance(raw_text, str) and raw_text:
            return raw_text
        if hasattr(resp, "read"):
            try:
                raw_b = resp.read()
                if isinstance(raw_b, (bytes, bytearray)):
                    return bytes(raw_b[:max_bytes]).decode("utf-8", errors="replace")
            except Exception:
                pass
    return ""


def _clone_cookies(cookies: Any) -> Any:
    """Return an isolated copy of a CookieJar/httpx.Cookies so concurrent folder workers never mutate shared state."""
    if cookies is None:
        return None
    if isinstance(cookies, dict):
        return dict(cookies)
    if isinstance(cookies, httpx.Cookies):
        src_jar = cookies.jar
        out = httpx.Cookies()
        dst_jar = out.jar
        lock = getattr(src_jar, "_cookies_lock", None)
        if lock is not None:
            with lock:
                items = list(src_jar)
        else:
            items = list(src_jar)
        for ck in items:
            dst_jar.set_cookie(copy.deepcopy(ck))
        return out
    if isinstance(cookies, http.cookiejar.CookieJar):
        dst = http.cookiejar.CookieJar()
        lock = getattr(cookies, "_cookies_lock", None)
        if lock is not None:
            with lock:
                items = list(cookies)
        else:
            items = list(cookies)
        for ck in items:
            dst.set_cookie(copy.deepcopy(ck))
        return dst
    try:
        return copy.deepcopy(cookies)
    except Exception:
        return cookies


_COOKIE_ALIAS_GROUPS: tuple[frozenset[str], ...] = (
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
    frozenset({"google.com", "googleusercontent.com"}),
)


def _same_site_for_cookies(url_a: str, url_b: str) -> bool:
    ha = (urlparse(url_a or "").hostname or "").lower().rstrip(".")
    hb = (urlparse(url_b or "").hostname or "").lower().rstrip(".")
    if not ha or not hb:
        return False
    if ha == hb:
        return True
    ra = _cookie_scope_domain(ha).lstrip(".")
    rb = _cookie_scope_domain(hb).lstrip(".")
    if not ra or not rb:
        return False
    if ra == rb:
        return True
    return any(ra in grp and rb in grp for grp in _COOKIE_ALIAS_GROUPS)


def _scoped_cookie_header(client: httpx.Client, target_url: str, origin_url: str, *origin_hosts: str) -> str:
    """Export client cookies for target_url, attaching origin-host cookies only when target_url is same-site/aliased."""
    if _same_site_for_cookies(target_url, origin_url):
        return _export_client_cookies(client, target_url, *origin_hosts)
    return _export_client_cookies(client, target_url)


def _finalize_probed_headers(
    client: httpx.Client,
    extra: dict[str, str] | None,
    direct_url: str,
    resolved_url: str,
) -> dict[str, str] | None:
    """Refresh or strip Cookie header when probe_http followed a cross-site redirect or HTTPS->HTTP downgrade."""
    if not extra or not resolved_url:
        return extra
    downgraded = (
        urlparse(direct_url).scheme.lower() == "https"
        and urlparse(resolved_url).scheme.lower() != "https"
    )
    if not downgraded and _same_site_for_cookies(resolved_url, direct_url):
        return extra
    out = dict(extra)
    ck = _export_client_cookies(client, resolved_url)
    if ck:
        out["Cookie"] = ck
    else:
        out.pop("Cookie", None)
    return out or None


def _fetch_html_or_direct(
    client: httpx.Client,
    url: str,
    pkg_label: str,
    *,
    headers: dict[str, str] | None = None,
    max_html_bytes: int = 4 * 1024 * 1024,
) -> tuple[GrabbedItem | None, int, str, str]:
    """Stream-inspect a URL: return a ready GrabbedItem immediately if binary/attachment (never OOMing on multi-GB links), else bounded HTML text."""
    with client.stream("GET", url, headers=headers) as resp:
        info = extract_probe_info(resp)
        if not info["is_html"] and resp.status_code < 400 and (
            info["is_attachment"] or (info["content_type"] and not info["content_type"].startswith("text/"))
        ):
            extra_out: dict[str, str] = {}
            if headers:
                for hk, hv in headers.items():
                    if hk.lower() == "referer" and hv:
                        extra_out["Referer"] = hv
            extra_hosts = (urlparse(url).hostname or "",) if _same_site_for_cookies(info["resolved_url"], url) else ()
            ck = _export_client_cookies(client, info["resolved_url"], *extra_hosts)
            if ck:
                extra_out["Cookie"] = ck
            item = _make_direct_item(
                url=url,
                resolved_url=info["resolved_url"],
                filename=info["filename"],
                package_name=pkg_label,
                size_bytes=int(info["content_length"] or 0),
                supports_range=bool(info["supports_range"]),
                content_type=info["content_type"],
                extra_headers=extra_out or None,
            )
            return item, resp.status_code, str(resp.url), ""
        chunks: list[bytes] = []
        total = 0
        for part in resp.iter_bytes(chunk_size=65536):
            if isinstance(part, (bytes, bytearray)):
                chunks.append(bytes(part))
                total += len(part)
                if total >= max_html_bytes:
                    break
        if chunks:
            raw_enc = getattr(resp, "encoding", None)
            enc = raw_enc if isinstance(raw_enc, str) and raw_enc else "utf-8"
            text = b"".join(chunks).decode(enc, errors="replace")
        elif not isinstance(resp, httpx.Response):
            raw_text = getattr(resp, "text", "")
            text = raw_text if isinstance(raw_text, str) else ""
        else:
            text = ""
        return None, resp.status_code, str(resp.url), text


# ---------------- MediaFire ----------------

def parse_mediafire_html(html_text: str, page_url: str) -> str | None:
    """Extract the direct download URL from a MediaFire file HTML page."""
    soup = BeautifulSoup(html_text, "lxml")
    btn = soup.find("a", {"id": "downloadButton"}) or soup.select_one('a[aria-label="Download file"]') or soup.select_one("a.input.popsok")
    if btn:
        scrambled = btn.get("data-scrambled-url")
        if scrambled and isinstance(scrambled, str):
            try:
                padded = scrambled.strip() + "=" * ((4 - len(scrambled.strip()) % 4) % 4)
                decoded = base64.b64decode(padded).decode("utf-8", errors="ignore").strip()
                if decoded.startswith(("http://", "https://")):
                    return decoded
            except Exception:
                pass
        href = btn.get("href")
        if href and isinstance(href, str):
            href = href.strip()
            if href.startswith("//"):
                href = "https:" + href
            if href.startswith(("http://", "https://")):
                return href
            if href.startswith("/") and not href.startswith("/?"):
                return urljoin(page_url, href)

    m = re.search(r"""https?://download\d*\.mediafire\.com/[^\s"'<>\\]+""", html_text)
    if m:
        return m.group(0)
    return None


def _resolve_mediafire_file(
    url: str,
    client: httpx.Client,
    cookies: Any = None,
    *,
    proxy_url: str | None = None,
    raise_on_cooldown: bool = False,
) -> GrabbedItem:
    direct_item, status_code, eff_url, html_text = _fetch_html_or_direct(
        client, url, "MediaFire", headers=_browser_headers("https://www.mediafire.com/")
    )
    if direct_item is not None:
        return direct_item
    gate = detect_captcha_or_challenge(html_text, status_code)
    if gate:
        return _make_error_item(url, "MediaFire", gate, can_open_browser=True)
    cd_msg = _check_html_cooldown(html_text, "mediafire", "MediaFire", raise_on_cooldown=raise_on_cooldown)
    if cd_msg:
        return _make_error_item(url, "MediaFire", cd_msg, can_open_browser=True)
    if status_code >= 400:
        return _make_error_item(url, "MediaFire", f"MediaFire returned HTTP {status_code}")

    direct = parse_mediafire_html(html_text, eff_url)
    if not direct:
        return _make_error_item(url, "MediaFire", "Could not locate MediaFire download button on page", can_open_browser=True)

    extra = {"Referer": "https://www.mediafire.com/"}
    ck = _scoped_cookie_header(client, direct, eff_url, "mediafire.com")
    if ck:
        extra["Cookie"] = ck
    try:
        info = _call_probe_http(direct, extra_headers=extra, cookies=cookies, client=client, proxy_url=proxy_url)
        if not info["is_html"] and info["status_code"] < 400:
            return _make_direct_item(
                url=url,
                resolved_url=info["resolved_url"],
                filename=info["filename"],
                package_name="MediaFire",
                size_bytes=int(info["content_length"] or 0),
                supports_range=bool(info["supports_range"]),
                content_type=info["content_type"],
                extra_headers=_finalize_probed_headers(client, extra, direct, info["resolved_url"]),
            )
        return _make_error_item(
            url,
            "MediaFire",
            "MediaFire returned a webpage instead of the file — click 'Verify in App' to download.",
            can_open_browser=True,
        )
    except Exception:
        pass

    fname = filename_from_url(direct)
    return _make_direct_item(
        url=url,
        resolved_url=direct,
        filename=fname,
        package_name="MediaFire",
        extra_headers=extra,
    )


def _resolve_mediafire(
    url: str,
    cookies: Any = None,
    *,
    proxy_url: str | None = None,
    raise_on_cooldown: bool = False,
) -> list[GrabbedItem]:
    parsed = urlparse(url)
    path = parsed.path

    with _make_resolver_client(
        proxy_url=proxy_url,
        target_url=url,
        follow_redirects=True,
        timeout=httpx.Timeout(15.0, connect=8.0),
        cookies=cookies,
    ) as client:
        # Folder URL: /folder/{key}/...
        folder_m = re.match(r"^/folder/([a-zA-Z0-9]+)", path)
        if folder_m:
            folder_key = folder_m.group(1)
            api_url = (
                f"https://www.mediafire.com/api/1.5/folder/get_content.php"
                f"?folder_key={folder_key}&content_type=files&response_format=json"
            )
            try:
                r = client.get(api_url, headers={"User-Agent": USER_AGENT})
                payload = _safe_json(r) or {}
                data = payload.get("response", {}) if isinstance(payload, dict) else {}
                files = (data.get("folder_content") or {}).get("files") or []
                if files:
                    entries: list[tuple[str, str, int]] = []
                    for f in files[:30]:
                        qkey = f.get("quickkey")
                        if not qkey:
                            continue
                        fname = sanitize_filename(f.get("filename") or "mediafire_file")
                        fsize = int(f.get("size") or 0)
                        file_page = f"https://www.mediafire.com/file/{qkey}/{quote(fname)}/file"
                        entries.append((file_page, fname, fsize))

                    eager_entries = entries[:10]
                    lazy_entries = entries[10:]
                    items: list[GrabbedItem] = []

                    def _resolve_folder_entry(entry: tuple[str, str, int]) -> GrabbedItem:
                        file_page, _fname, fsize = entry
                        local_cookies = _clone_cookies(cookies)
                        try:
                            with _make_resolver_client(
                                proxy_url=proxy_url,
                                target_url=file_page,
                                follow_redirects=True,
                                timeout=httpx.Timeout(15.0, connect=8.0),
                                cookies=local_cookies,
                            ) as sub_cli:
                                resolved_item = _resolve_mediafire_file(
                                    file_page, sub_cli, cookies=local_cookies, proxy_url=proxy_url
                                )
                        except Exception as exc:
                            return _make_error_item(
                                file_page,
                                f"MediaFire ({folder_key})",
                                f"MediaFire file error: {_redact_proxy_error(str(exc), proxy_url)}",
                                can_open_browser=True,
                            )
                        if resolved_item.size_bytes == 0 and fsize > 0:
                            resolved_item.size_bytes = fsize
                        resolved_item.package_name = f"MediaFire ({folder_key})"
                        return resolved_item

                    if len(eager_entries) > 1:
                        with ThreadPoolExecutor(max_workers=min(4, len(eager_entries))) as pool:
                            futs = [
                                pool.submit(contextvars.copy_context().run, _resolve_folder_entry, ent)
                                for ent in eager_entries
                            ]
                            items.extend(f.result() for f in futs)
                    elif eager_entries:
                        items.append(_resolve_folder_entry(eager_entries[0]))

                    for file_page, fname, fsize in lazy_entries:
                        items.append(
                            _make_direct_item(
                                url=file_page,
                                resolved_url=file_page,
                                filename=fname,
                                package_name=f"MediaFire ({folder_key})",
                                size_bytes=fsize,
                                extra_headers={"Referer": "https://www.mediafire.com/"},
                            )
                        )
                    if items:
                        return items
            except HostCooldownDetected:
                raise
            except Exception as exc:
                return [_make_error_item(url, "MediaFire", f"MediaFire folder error: {_redact_proxy_error(str(exc), proxy_url)}")]

        return [
            _resolve_mediafire_file(
                url, client, cookies=cookies, proxy_url=proxy_url, raise_on_cooldown=raise_on_cooldown
            )
        ]


# ---------------- Google Drive ----------------

def parse_gdrive_confirm_html(html_text: str, page_url: str) -> str | None:
    """Parse Google Drive's large-file virus-scan warning form or confirmation link to get the confirmed URL."""
    soup = BeautifulSoup(html_text, "lxml")
    form = soup.find("form", {"id": "download-form"})
    if form:
        action = urljoin(page_url, str(form.get("action") or page_url))
        params: dict[str, str] = {}
        for inp in form.find_all("input"):
            name = inp.get("name")
            val = inp.get("value")
            if name and val is not None:
                params[str(name)] = str(val)
        if params:
            sep = "&" if "?" in action else "?"
            return f"{action}{sep}{urlencode(params)}"

    link = soup.find("a", {"id": "uc-download-link"})
    if not link:
        for cand in soup.find_all("a", href=True):
            href_str = str(cand["href"])
            if "export=download" in href_str and "confirm=" in href_str:
                link = cand
                break
    if link and link.get("href"):
        return urljoin(page_url, str(link["href"]))
    return None


def _gdrive_item_from_info(url: str, info: dict[str, Any], extra_headers: dict[str, str] | None = None) -> GrabbedItem:
    return _make_direct_item(
        url=url,
        resolved_url=info["resolved_url"],
        filename=info["filename"],
        package_name="Google Drive",
        size_bytes=int(info["content_length"] or 0),
        supports_range=bool(info["supports_range"]),
        content_type=info["content_type"],
        extra_headers=extra_headers,
    )


def _classify_gdrive_error(url: str, html_text: str, last_url: str, last_status: int) -> GrabbedItem | None:
    low_html = html_text.lower()
    low_url = last_url.lower()
    if any(m in low_html for m in ("too many users have viewed or downloaded", "download quota exceeded", "exceeded the number of")):
        return _make_error_item(
            url,
            "Google Drive",
            "Google Drive download quota exceeded for this file — try again later or click 'Verify in App' while signed in.",
            can_open_browser=True,
        )
    if (
        last_status in (401, 403)
        or "accounts.google.com" in low_url
        or any(m in low_html for m in ("you need access", "request access", "sign in"))
    ):
        return _make_error_item(
            url,
            "Google Drive",
            "Google Drive file requires sign-in or access permission — click 'Verify in App' to sign in and download.",
            can_open_browser=True,
        )
    if last_status == 404 or any(m in low_html for m in ("does not exist", "in the owner's trash", "sorry, the file you have requested")):
        return _make_error_item(
            url,
            "Google Drive",
            "Google Drive file not found or in trash.",
            can_open_browser=False,
        )
    gate = detect_captcha_or_challenge(html_text, last_status)
    if gate:
        return _make_error_item(url, "Google Drive", gate, can_open_browser=True)
    return None


def _resolve_gdrive(url: str, cookies: Any = None, *, proxy_url: str | None = None) -> list[GrabbedItem]:
    parsed = urlparse(url)
    path = parsed.path
    if "/folders/" in path:
        return [_make_error_item(url, "Google Drive", "Google Drive folder links require browser download or individual file URLs.", can_open_browser=True)]

    file_m = re.search(r"/file/d/([a-zA-Z0-9_-]+)", path)
    qs = parse_qs(parsed.query)
    file_id = file_m.group(1) if file_m else (qs.get("id", [None])[0])
    if not file_id:
        return []

    direct = f"https://drive.usercontent.google.com/download?id={file_id}&export=download&confirm=t"
    uc_url = f"https://drive.google.com/uc?export=download&id={file_id}&confirm=t"
    html_text = ""
    last_url = direct
    last_status = 200

    try:
        with _make_resolver_client(
            proxy_url=proxy_url,
            target_url=direct,
            follow_redirects=True,
            timeout=httpx.Timeout(15.0, connect=8.0),
            headers={"User-Agent": USER_AGENT},
            cookies=cookies,
        ) as client:
            with client.stream("GET", direct) as resp:
                info = extract_probe_info(resp)
                last_url = str(resp.url)
                last_status = resp.status_code
                if not info["is_html"] and resp.status_code < 400:
                    ck = _scoped_cookie_header(client, info["resolved_url"], direct, "google.com")
                    return [_gdrive_item_from_info(url, info, {"Cookie": ck} if ck else None)]
                html_text = _read_bounded_text(resp)

            confirmed = parse_gdrive_confirm_html(html_text, last_url)
            if confirmed:
                with client.stream("GET", confirmed) as c_resp:
                    c_info = extract_probe_info(c_resp)
                    last_url = str(c_resp.url)
                    last_status = c_resp.status_code
                    if not c_info["is_html"] and c_resp.status_code < 400:
                        ck = _scoped_cookie_header(client, c_info["resolved_url"], confirmed, "google.com")
                        return [_gdrive_item_from_info(url, c_info, {"Cookie": ck} if ck else None)]
                    html_text = _read_bounded_text(c_resp)
                mid_err = _classify_gdrive_error(url, html_text, last_url, last_status)
                if mid_err is not None:
                    return [mid_err]
            else:
                early_err = _classify_gdrive_error(url, html_text, last_url, last_status)
                if early_err is not None:
                    return [early_err]

            with client.stream("GET", uc_url) as uc_resp:
                uc_info = extract_probe_info(uc_resp)
                last_url = str(uc_resp.url)
                last_status = uc_resp.status_code
                if not uc_info["is_html"] and uc_resp.status_code < 400:
                    ck = _scoped_cookie_header(client, uc_info["resolved_url"], uc_url, "google.com")
                    return [_gdrive_item_from_info(url, uc_info, {"Cookie": ck} if ck else None)]
                uc_html = _read_bounded_text(uc_resp)
                if uc_html:
                    html_text = uc_html

            confirmed2 = parse_gdrive_confirm_html(html_text, last_url)
            if confirmed2:
                with client.stream("GET", confirmed2) as c2_resp:
                    c2_info = extract_probe_info(c2_resp)
                    last_url = str(c2_resp.url)
                    last_status = c2_resp.status_code
                    if not c2_info["is_html"] and c2_resp.status_code < 400:
                        ck = _scoped_cookie_header(client, c2_info["resolved_url"], confirmed2, "google.com")
                        return [_gdrive_item_from_info(url, c2_info, {"Cookie": ck} if ck else None)]
                    html_text = _read_bounded_text(c2_resp)
            else:
                uc_err = _classify_gdrive_error(url, html_text, last_url, last_status)
                if uc_err is not None:
                    return [uc_err]

            final_err = _classify_gdrive_error(url, html_text, last_url, last_status)
            if final_err is not None:
                return [final_err]
    except Exception as exc:
        return [_make_error_item(url, "Google Drive", f"Google Drive probe failed: {_redact_proxy_error(str(exc), proxy_url)}", can_open_browser=True)]

    return [
        _make_error_item(
            url,
            "Google Drive",
            "Google Drive returned a webpage instead of a downloadable file — click 'Verify in App' to download.",
            can_open_browser=True,
        )
    ]


# ---------------- GoFile ----------------

def parse_gofile_response(
    data: dict[str, Any],
    token: str,
    page_url: str,
    *,
    force_fragment: bool = False,
) -> list[GrabbedItem]:
    """Convert a GoFile API v2 contents payload into GrabbedItems."""
    if data.get("status") != "ok":
        return []
    root = data.get("data") or {}
    pkg_name = sanitize_filename(root.get("name") or "GoFile", "GoFile")
    children = root.get("children") or {}
    if isinstance(children, list):
        entries = children
    elif isinstance(children, dict):
        entries = list(children.values())
    else:
        entries = []

    items: list[GrabbedItem] = []
    headers = {"Cookie": f"accountToken={token}"}
    for child in entries:
        if not isinstance(child, dict):
            continue
        if child.get("type") == "folder":
            continue
        link = str(child.get("link") or child.get("directLink") or "")
        if not link:
            continue
        fname = sanitize_filename(child.get("name") or filename_from_url(link))
        size = int(child.get("size") or 0)
        child_id = str(child.get("id") or "")
        item_url = (
            f"{page_url}#{child_id}"
            if ((len(entries) > 1 or force_fragment) and child_id)
            else (link if len(entries) > 1 else page_url)
        )
        items.append(
            _make_direct_item(
                url=item_url,
                resolved_url=link,
                filename=fname,
                package_name=pkg_name,
                size_bytes=size,
                supports_range=True,
                content_type=str(child.get("mimetype") or ""),
                extra_headers=headers,
            )
        )
    return items


_GOFILE_WT_LOCK = threading.Lock()
_GOFILE_WT_CACHE: tuple[float, str] = (0.0, "4fd6sg89d7s6")
_GOFILE_TOKEN_LOCK = threading.Lock()
_GOFILE_TOKEN_CACHE: tuple[float, str] = (0.0, "")
_GOFILE_PROXY_TOKEN_CACHE: dict[str, tuple[float, str]] = {}
_GOFILE_PROXY_CACHE_MAX = 64
_GOFILE_TOKEN_TTL = 600.0


def _get_gofile_token(
    client: httpx.Client,
    *,
    force_refresh: bool = False,
    proxy_url: str | None = None,
) -> tuple[str, str]:
    """Acquire or reuse a cached GoFile guest token (10 min TTL, bounded & isolated per proxy route); returns (token, error_msg)."""
    global _GOFILE_TOKEN_CACHE
    norm_proxy = _normalize_proxy_url(proxy_url) or ""
    now = time.monotonic()
    if not force_refresh:
        with _GOFILE_TOKEN_LOCK:
            if norm_proxy and _GOFILE_PROXY_TOKEN_CACHE:
                expired = [
                    k for k, (ts_v, _tk) in _GOFILE_PROXY_TOKEN_CACHE.items() if (now - ts_v) >= _GOFILE_TOKEN_TTL
                ]
                for k in expired:
                    _GOFILE_PROXY_TOKEN_CACHE.pop(k, None)
            ts, tok = _GOFILE_PROXY_TOKEN_CACHE.get(norm_proxy, (0.0, "")) if norm_proxy else _GOFILE_TOKEN_CACHE
            if tok and (now - ts) < _GOFILE_TOKEN_TTL:
                return tok, ""
    acc = client.post("https://api.gofile.io/accounts")
    acc_json = _safe_json(acc)
    if not isinstance(acc_json, dict):
        gate = detect_captcha_or_challenge(acc.text, acc.status_code)
        return "", gate or f"GoFile API returned HTTP {acc.status_code}"
    token = str(((acc_json.get("data") or {}).get("token")) or "")
    if not token:
        return "", "Could not acquire GoFile guest token"
    now_store = time.monotonic()
    with _GOFILE_TOKEN_LOCK:
        if norm_proxy:
            expired = [
                k for k, (ts_v, _tk) in _GOFILE_PROXY_TOKEN_CACHE.items() if (now_store - ts_v) >= _GOFILE_TOKEN_TTL
            ]
            for k in expired:
                _GOFILE_PROXY_TOKEN_CACHE.pop(k, None)
            _GOFILE_PROXY_TOKEN_CACHE[norm_proxy] = (now_store, token)
            while len(_GOFILE_PROXY_TOKEN_CACHE) > _GOFILE_PROXY_CACHE_MAX:
                oldest_k = min(_GOFILE_PROXY_TOKEN_CACHE, key=lambda k: _GOFILE_PROXY_TOKEN_CACHE[k][0])
                _GOFILE_PROXY_TOKEN_CACHE.pop(oldest_k, None)
        else:
            _GOFILE_TOKEN_CACHE = (now_store, token)
    return token, ""


def _get_gofile_wt(client: httpx.Client) -> str:
    global _GOFILE_WT_CACHE
    now = time.monotonic()
    with _GOFILE_WT_LOCK:
        ts, val = _GOFILE_WT_CACHE
        if ts > 0.0 and (now - ts) < 3600.0:
            return val
    fetched = False
    try:
        r = client.get("https://gofile.io/dist/js/config.js", timeout=6.0)
        if r.status_code == 200:
            m = re.search(r"""wt\s*[:=]\s*["']([A-Za-z0-9_-]{8,32})["']""", r.text)
            if m:
                val = m.group(1)
                fetched = True
    except Exception:
        pass
    if fetched:
        with _GOFILE_WT_LOCK:
            _GOFILE_WT_CACHE = (now, val)
    return val


def _resolve_gofile(url: str, cookies: Any = None, *, proxy_url: str | None = None) -> list[GrabbedItem]:
    parsed = urlparse(url)
    m = re.match(r"^/d/([a-zA-Z0-9_-]+)", parsed.path)
    if not m:
        return []
    content_id = m.group(1)
    wanted_child = (parsed.fragment or "").strip()
    clean_page_url = url.split("#", 1)[0]

    try:
        with _make_resolver_client(
            proxy_url=proxy_url,
            target_url=url,
            follow_redirects=True,
            timeout=httpx.Timeout(15.0, connect=8.0),
            headers={"User-Agent": USER_AGENT},
            cookies=cookies,
        ) as client:
            token, tok_err = _get_gofile_token(client, proxy_url=proxy_url)
            if not token:
                return [_make_error_item(url, "GoFile", tok_err or "Could not acquire GoFile guest token", can_open_browser=True)]
            wt = _get_gofile_wt(client)

            def _fetch_contents(cid: str, tok: str) -> tuple[dict[str, Any] | None, int]:
                r = client.get(
                    f"https://api.gofile.io/contents/{cid}",
                    params={"wt": wt},
                    headers={"Authorization": f"Bearer {tok}"},
                )
                js = _safe_json(r)
                return (js if isinstance(js, dict) else None), r.status_code

            res_json, res_status = _fetch_contents(content_id, token)
            # If cached token was rejected, refresh once automatically
            if isinstance(res_json, dict) and str(res_json.get("status") or "") in ("error-notAuth", "error-auth", "error-token"):
                token, tok_err = _get_gofile_token(client, force_refresh=True, proxy_url=proxy_url)
                if token:
                    res_json, res_status = _fetch_contents(content_id, token)
            if not isinstance(res_json, dict):
                return [_make_error_item(url, "GoFile", f"GoFile contents returned non-JSON HTTP {res_status}", can_open_browser=True)]

            root_data = res_json.get("data") if isinstance(res_json.get("data"), dict) else {}
            pw_stat = str(root_data.get("passwordStatus") or "").lower()
            if root_data.get("password") and pw_stat in ("passwordrequired", "passwordwrong"):
                return [_make_error_item(url, "GoFile", "GoFile folder is password-protected — click 'Verify in App' to unlock and download.", can_open_browser=True)]

            root_pkg = sanitize_filename(str(root_data.get("name") or "GoFile"), "GoFile")
            items = parse_gofile_response(res_json, token, clean_page_url)

            # Recurse into nested GoFile subfolders (bounded depth & count)
            visited_folders: set[str] = {content_id}
            queue: list[tuple[str, int]] = []

            def _enqueue_subfolders(payload: dict[str, Any], depth: int) -> None:
                if depth >= 3:
                    return
                children = (payload.get("data") or {}).get("children") or {}
                entries = children if isinstance(children, list) else (list(children.values()) if isinstance(children, dict) else [])
                for child in entries:
                    if isinstance(child, dict) and child.get("type") == "folder":
                        sub_id = str(child.get("code") or child.get("id") or "")
                        if sub_id and sub_id not in visited_folders:
                            visited_folders.add(sub_id)
                            queue.append((sub_id, depth + 1))

            _enqueue_subfolders(res_json, 0)
            while queue and len(items) < 200:
                sub_id, depth = queue.pop(0)
                sub_json, _ = _fetch_contents(sub_id, token)
                if not isinstance(sub_json, dict) or sub_json.get("status") != "ok":
                    continue
                sub_items = parse_gofile_response(sub_json, token, clean_page_url, force_fragment=True)
                for sit in sub_items:
                    sit.package_name = root_pkg
                    items.append(sit)
                    if len(items) >= 200:
                        break
                _enqueue_subfolders(sub_json, depth)

            if items:
                if wanted_child:
                    matched = [it for it in items if it.url.endswith(f"#{wanted_child}")]
                    if matched:
                        return matched
                return items
            status = res_json.get("status", "unknown")
            return [_make_error_item(url, "GoFile", f"GoFile returned status: {status}", can_open_browser=True)]
    except Exception as exc:
        return [_make_error_item(url, "GoFile", f"GoFile error: {_redact_proxy_error(str(exc), proxy_url)}")]


# ---------------- Pixeldrain ----------------

def _resolve_pixeldrain(
    url: str,
    cookies: Any = None,
    *,
    proxy_url: str | None = None,
    raise_on_cooldown: bool = False,
) -> list[GrabbedItem]:
    parsed = urlparse(url)
    with _make_resolver_client(
        proxy_url=proxy_url,
        target_url=url,
        follow_redirects=True,
        timeout=httpx.Timeout(12.0, connect=8.0),
        headers={"User-Agent": USER_AGENT},
        cookies=cookies,
    ) as client:
        file_m = re.match(r"^/u/([a-zA-Z0-9_-]+)", parsed.path)
        if file_m:
            fid = file_m.group(1)
            direct = f"https://pixeldrain.com/api/file/{fid}?download"
            try:
                r = client.get(f"https://pixeldrain.com/api/file/{fid}/info")
                ctype = (r.headers.get("content-type") or "").lower()
                if r.status_code in (401, 403, 429) or "html" in ctype:
                    gate = detect_captcha_or_challenge(r.text, r.status_code)
                    if not gate and r.status_code == 429:
                        ra_raw = str(r.headers.get("retry-after") or "").strip()
                        if ra_raw.isdigit() and raise_on_cooldown:
                            wait_ra = max(5, int(ra_raw))
                            raise HostCooldownDetected(
                                "pixeldrain",
                                wait_ra,
                                f"Pixeldrain rate limit active (wait {_format_wait_duration(wait_ra)}).",
                                exact=True,
                            )
                    if not gate:
                        cd_msg = _check_html_cooldown(
                            r.text, "pixeldrain", "Pixeldrain", raise_on_cooldown=raise_on_cooldown
                        )
                        if cd_msg:
                            return [_make_error_item(url, "Pixeldrain", cd_msg, can_open_browser=True)]
                    return [
                        _make_error_item(
                            url,
                            "Pixeldrain",
                            gate or f"Pixeldrain limit/gate active (HTTP {r.status_code}). Open in app to verify or wait for cooldown.",
                            can_open_browser=True,
                        )
                    ]
                if r.status_code == 404:
                    return [_make_error_item(url, "Pixeldrain", "Pixeldrain file not found (HTTP 404).", can_open_browser=False)]
                info = _safe_json(r) or {}
                if str(info.get("value") or "") == "file_not_found":
                    return [_make_error_item(url, "Pixeldrain", "Pixeldrain file not found.", can_open_browser=False)]
                if str(info.get("value") or "") == "captcha_required":
                    return [_make_error_item(url, "Pixeldrain", f"Pixeldrain limit/CAPTCHA active ({info.get('message') or 'captcha required'}). Open in app or wait for cooldown.", can_open_browser=True)]
                if info.get("success", True) and info.get("name"):
                    return [
                        _make_direct_item(
                            url=url,
                            resolved_url=direct,
                            filename=sanitize_filename(info["name"]),
                            package_name="Pixeldrain",
                            size_bytes=int(info.get("size") or 0),
                            supports_range=True,
                            content_type=str(info.get("mime_type") or ""),
                        )
                    ]
                pinfo = _call_probe_http(direct, cookies=cookies, client=client, proxy_url=proxy_url)
                if not pinfo["is_html"] and pinfo["status_code"] < 400:
                    return [
                        _make_direct_item(
                            url=url,
                            resolved_url=pinfo["resolved_url"],
                            filename=pinfo["filename"] or f"{fid}.bin",
                            package_name="Pixeldrain",
                            size_bytes=int(pinfo["content_length"] or 0),
                            supports_range=bool(pinfo["supports_range"]),
                            content_type=pinfo["content_type"],
                        )
                    ]
            except HostCooldownDetected:
                raise
            except Exception as exc:
                return [_make_error_item(url, "Pixeldrain", f"Pixeldrain error: {_redact_proxy_error(str(exc), proxy_url)}", can_open_browser=True)]
            return [_make_error_item(url, "Pixeldrain", "Pixeldrain returned a webpage or unavailable file — click 'Verify in App' to download.", can_open_browser=True)]

        list_m = re.match(r"^/l/([a-zA-Z0-9_-]+)", parsed.path)
        if list_m:
            lid = list_m.group(1)
            try:
                r = client.get(f"https://pixeldrain.com/api/list/{lid}")
                data = _safe_json(r)
                if not isinstance(data, dict):
                    return [_make_error_item(url, "Pixeldrain", f"Pixeldrain returned non-JSON HTTP {r.status_code}", can_open_browser=True)]
                title = sanitize_filename(data.get("title") or f"Pixeldrain ({lid})")
                items = []
                for f in data.get("files") or []:
                    fid = f.get("id")
                    if not fid:
                        continue
                    items.append(
                        _make_direct_item(
                            url=f"https://pixeldrain.com/u/{fid}",
                            resolved_url=f"https://pixeldrain.com/api/file/{fid}?download",
                            filename=sanitize_filename(f.get("name") or f"{fid}.bin"),
                            package_name=title,
                            size_bytes=int(f.get("size") or 0),
                            supports_range=True,
                            content_type=str(f.get("mime_type") or ""),
                        )
                    )
                if items:
                    return items
            except Exception as exc:
                return [_make_error_item(url, "Pixeldrain", f"Pixeldrain list error: {_redact_proxy_error(str(exc), proxy_url)}")]
    return []


# ---------------- GitHub Releases ----------------

def _resolve_github(url: str, *, proxy_url: str | None = None) -> list[GrabbedItem]:
    parsed = urlparse(url)
    parts = [p for p in parsed.path.split("/") if p]
    # GitHub blob -> raw.githubusercontent.com
    if len(parts) >= 5 and parts[2] == "blob":
        owner, repo, _, ref = parts[:4]
        rest = "/".join(parts[4:])
        raw_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{ref}/{rest}"
        try:
            info = _call_probe_http(raw_url, proxy_url=proxy_url)
            if not info["is_html"] and info["status_code"] < 400:
                return [
                    _make_direct_item(
                        url=url,
                        resolved_url=info["resolved_url"],
                        filename=info["filename"],
                        package_name=f"{owner}/{repo}",
                        size_bytes=int(info["content_length"] or 0),
                        supports_range=bool(info["supports_range"]),
                        content_type=info["content_type"],
                    )
                ]
        except Exception:
            pass
        return [_make_error_item(url, f"{owner}/{repo}", "GitHub returned a webpage or error instead of raw file.", can_open_browser=True)]

    # GitHub Releases page -> GitHub REST API assets (never hijack direct /releases/download/<tag>/<asset> URLs!)
    if len(parts) >= 3 and parts[2] == "releases":
        owner, repo = parts[0], parts[1]
        if len(parts) >= 4 and parts[3] == "download":
            return _resolve_generic_direct(url, f"{owner}/{repo}", **({"proxy_url": proxy_url} if proxy_url else {}))
        if len(parts) >= 5 and parts[3] == "tag":
            tag_path = unquote("/".join(parts[4:]))
            api_url = f"https://api.github.com/repos/{owner}/{repo}/releases/tags/{quote(tag_path, safe='')}"
        elif len(parts) == 3 or (len(parts) == 4 and parts[3] == "latest"):
            api_url = f"https://api.github.com/repos/{owner}/{repo}/releases/latest"
        else:
            return []
        try:
            with _make_resolver_client(
                proxy_url=proxy_url,
                target_url=api_url,
                follow_redirects=True,
                timeout=httpx.Timeout(12.0, connect=6.0),
                headers={"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"},
            ) as client:
                r = client.get(api_url)
                if r.status_code == 200:
                    rel = _safe_json(r) or {}
                    tag = rel.get("tag_name") or "release"
                    pkg = sanitize_filename(f"{repo} {tag}")
                    assets = rel.get("assets") or []
                    if assets:
                        return [
                            _make_direct_item(
                                url=a["browser_download_url"],
                                resolved_url=a["browser_download_url"],
                                filename=sanitize_filename(a["name"]),
                                package_name=pkg,
                                size_bytes=int(a.get("size") or 0),
                                supports_range=True,
                                content_type=str(a.get("content_type") or ""),
                            )
                            for a in assets
                            if a.get("browser_download_url")
                        ]
        except Exception:
            pass
    return []


# ---------------- SourceForge, Dropbox, HuggingFace, Buzzheavier, OneDrive ----------------

def _resolve_sourceforge(url: str, *, proxy_url: str | None = None) -> list[GrabbedItem]:
    if "/files/" not in url and not url.endswith("/download"):
        return []
    try:
        # SourceForge serves the mirror binary immediately when User-Agent is curl
        info = _call_probe_http(url, user_agent="curl/8.5.0", proxy_url=proxy_url)
        if not info["is_html"] and info["status_code"] < 400:
            return [
                _make_direct_item(
                    url=url,
                    resolved_url=info["resolved_url"],
                    filename=info["filename"],
                    package_name="SourceForge",
                    size_bytes=int(info["content_length"] or 0),
                    supports_range=bool(info["supports_range"]),
                    content_type=info["content_type"],
                    extra_headers={"User-Agent": "curl/8.5.0"},
                )
            ]
    except Exception:
        pass
    return []


def parse_buzzheavier_hx_get(html_text: str) -> tuple[str | None, str]:
    """Extract signed HTMX download path and page title filename from Buzzheavier HTML."""
    m = re.search(r"""hx-get=["']([^"']*/download(?:\?[^"']+)?)["']""", html_text)
    hx_path = html_lib.unescape(m.group(1)) if m else None
    t_match = re.search(r"<title[^>]*>(.*?)</title>", html_text, re.IGNORECASE | re.DOTALL)
    title_name = sanitize_filename(html_lib.unescape(t_match.group(1).strip())) if t_match else ""
    return hx_path, title_name


def _resolve_buzzheavier(
    url: str,
    cookies: Any = None,
    *,
    proxy_url: str | None = None,
    raise_on_cooldown: bool = False,
) -> list[GrabbedItem]:
    parsed = urlparse(url)
    segs = [s for s in parsed.path.strip("/").split("/") if s]
    if not segs:
        return []
    fid = segs[1] if (segs[0].lower() == "f" and len(segs) >= 2) else segs[0]
    origin = f"{parsed.scheme or 'https'}://{parsed.netloc}"
    page_url = f"{origin}/{fid}"
    try:
        with _make_resolver_client(
            proxy_url=proxy_url,
            target_url=url,
            follow_redirects=True,
            timeout=httpx.Timeout(15.0, connect=8.0),
            headers=_browser_headers("https://buzzheavier.com/"),
            cookies=cookies,
        ) as client:
            direct_item, status_code, eff_url, html_text = _fetch_html_or_direct(client, url, "Buzzheavier")
            if direct_item is not None:
                return [direct_item]
            gate = detect_captcha_or_challenge(html_text, status_code)
            if gate:
                return [_make_error_item(url, "Buzzheavier", gate, can_open_browser=True)]
            cd_msg = _check_html_cooldown(html_text, "buzzheavier", "Buzzheavier", raise_on_cooldown=raise_on_cooldown)
            if cd_msg:
                return [_make_error_item(url, "Buzzheavier", cd_msg, can_open_browser=True)]
            if status_code == 404:
                return [_make_error_item(url, "Buzzheavier", "Buzzheavier file not found (HTTP 404).", can_open_browser=False)]
            eff_parsed = urlparse(eff_url or url)
            eff_origin = f"{eff_parsed.scheme or 'https'}://{eff_parsed.netloc}" if eff_parsed.netloc else origin
            hx_path, fallback_name = parse_buzzheavier_hx_get(html_text)
            dl_endpoint = urljoin(eff_url or eff_origin, hx_path) if hx_path else f"{eff_origin}/{fid}/download"

            dl_r = client.get(
                dl_endpoint,
                follow_redirects=False,
                headers={
                    "User-Agent": USER_AGENT,
                    "Referer": eff_url,
                    "HX-Request": "true",
                    "HX-Current-URL": eff_url,
                },
            )
            direct = dl_r.headers.get("hx-redirect") or dl_r.headers.get("location")
            if not direct:
                return [_make_error_item(url, "Buzzheavier", "Buzzheavier did not return a CDN download redirect.", can_open_browser=True)]
            if not direct.startswith(("http://", "https://")):
                direct = urljoin(eff_url or eff_origin, direct)
            if direct.rstrip("/") in (page_url.rstrip("/"), url.rstrip("/"), (eff_url or "").rstrip("/")):
                return [
                    _make_error_item(
                        url,
                        "Buzzheavier",
                        "Buzzheavier rejected the signed download request (token expired or browser verification needed).",
                        can_open_browser=True,
                    )
                ]
            extra = {"Referer": eff_url}
            ck = _scoped_cookie_header(client, direct, eff_url, eff_parsed.hostname or "buzzheavier.com", "buzzheavier.com")
            if ck:
                extra["Cookie"] = ck
            info = _call_probe_http(direct, extra_headers=extra, cookies=cookies, client=client, proxy_url=proxy_url)
            if info["is_html"] or info["status_code"] >= 400:
                return [
                    _make_error_item(
                        url,
                        "Buzzheavier",
                        f"Buzzheavier CDN returned HTTP {info['status_code']} (link gated or expired).",
                        can_open_browser=True,
                    )
                ]
            return [
                _make_direct_item(
                    url=url,
                    resolved_url=info["resolved_url"],
                    filename=info["filename"] or fallback_name or f"{fid}.bin",
                    package_name="Buzzheavier",
                    size_bytes=int(info["content_length"] or 0),
                    supports_range=bool(info["supports_range"]),
                    content_type=info["content_type"],
                    extra_headers=_finalize_probed_headers(client, extra, direct, info["resolved_url"]),
                )
            ]
    except HostCooldownDetected:
        raise
    except Exception as exc:
        return [_make_error_item(url, "Buzzheavier", f"Buzzheavier error: {_redact_proxy_error(str(exc), proxy_url)}", can_open_browser=True)]


def _resolve_generic_direct(
    url: str,
    pkg_label: str,
    cookies: Any = None,
    *,
    orig_url: str = "",
    proxy_url: str | None = None,
) -> list[GrabbedItem]:
    try:
        info = _call_probe_http(url, cookies=cookies, proxy_url=proxy_url)
        if not info["is_html"] and info["status_code"] < 400:
            return [
                _make_direct_item(
                    url=orig_url or url,
                    resolved_url=info["resolved_url"],
                    filename=info["filename"],
                    package_name=pkg_label,
                    size_bytes=int(info["content_length"] or 0),
                    supports_range=bool(info["supports_range"]),
                    content_type=info["content_type"],
                )
            ]
    except Exception:
        pass
    return []


# ---------------- Archive.org ----------------

def parse_archive_org_metadata(identifier: str, data: dict[str, Any], page_url: str) -> list[GrabbedItem]:
    """Extract downloadable files from an archive.org /metadata/{id} JSON payload."""
    files = data.get("files") or []
    meta = data.get("metadata") or {}
    pkg = sanitize_filename(str(meta.get("title") or identifier), identifier)
    skip_formats = {"Metadata", "Item Tile", "Archive BitTorrent", "MARC Binary", "MARC Source", "JSON"}
    items: list[GrabbedItem] = []
    for f in files:
        if not isinstance(f, dict):
            continue
        name = str(f.get("name") or "")
        fmt = str(f.get("format") or "")
        if not name or name.endswith(("_meta.xml", "_files.xml", "_meta.sqlite", "_archive.torrent")) or fmt in skip_formats:
            continue
        if f.get("private") in (True, "true", "1"):
            continue
        dl_url = f"https://archive.org/download/{identifier}/{quote(name, safe='/')}"
        fname = sanitize_filename(PurePosixPath(name).name)
        size = int(f.get("size") or 0) if str(f.get("size") or "").isdigit() else 0
        items.append(
            _make_direct_item(
                url=dl_url,
                resolved_url=dl_url,
                filename=fname,
                package_name=pkg,
                size_bytes=size,
                supports_range=True,
            )
        )
        if len(items) >= 80:
            break
    return items


def _resolve_archive_org(url: str, *, proxy_url: str | None = None) -> list[GrabbedItem]:
    parsed = urlparse(url)
    m = re.match(r"^/details/([^/?#]+)", parsed.path)
    if not m:
        return []
    identifier = m.group(1)
    meta_url = f"https://archive.org/metadata/{identifier}"
    try:
        with _make_resolver_client(
            proxy_url=proxy_url,
            target_url=meta_url,
            follow_redirects=True,
            timeout=httpx.Timeout(15.0, connect=8.0),
            headers={"User-Agent": USER_AGENT},
        ) as client:
            r = client.get(meta_url)
            if r.status_code == 200:
                payload = _safe_json(r)
                if isinstance(payload, dict):
                    items = parse_archive_org_metadata(identifier, payload, url)
                    if items:
                        return items
    except Exception as exc:
        return [_make_error_item(url, "Archive.org", f"Archive.org metadata error: {_redact_proxy_error(str(exc), proxy_url)}")]
    return []


# ---------------- Krakenfiles ----------------

def parse_krakenfiles_html(html_text: str, page_url: str) -> tuple[str | None, str | None, str]:
    """Parse Krakenfiles download form (action_url, token, filename)."""
    soup = BeautifulSoup(html_text, "lxml")
    form = soup.find("form", {"id": "dl-form"})
    if not form:
        return None, None, ""
    action = str(form.get("action") or "").strip()
    token_el = form.find("input", {"name": "token"})
    token = str(token_el.get("value") or "").strip() if token_el else ""
    h5 = soup.select_one("h5.coin-name, .file-name, title")
    fname = sanitize_filename(h5.get_text(strip=True) if h5 else "") if h5 else ""
    if action:
        action = urljoin(page_url, action)
    return (action or None), (token or None), fname


def _resolve_krakenfiles(
    url: str,
    cookies: Any = None,
    *,
    proxy_url: str | None = None,
    raise_on_cooldown: bool = False,
) -> list[GrabbedItem]:
    try:
        with _make_resolver_client(
            proxy_url=proxy_url,
            target_url=url,
            follow_redirects=True,
            timeout=httpx.Timeout(15.0, connect=8.0),
            headers={"User-Agent": USER_AGENT},
            cookies=cookies,
        ) as client:
            direct_item, status_code, eff_url, html_text = _fetch_html_or_direct(
                client, url, "Krakenfiles", headers=_browser_headers(url)
            )
            if direct_item is not None:
                return [direct_item]
            gate = detect_captcha_or_challenge(html_text, status_code)
            if gate:
                return [_make_error_item(url, "Krakenfiles", gate, can_open_browser=True)]
            cd_msg = _check_html_cooldown(html_text, "krakenfiles", "Krakenfiles", raise_on_cooldown=raise_on_cooldown)
            if cd_msg:
                return [_make_error_item(url, "Krakenfiles", cd_msg, can_open_browser=True)]
            action, token, fname = parse_krakenfiles_html(html_text, eff_url)
            if not action or not token:
                return [_make_error_item(url, "Krakenfiles", "Could not find Krakenfiles download token", can_open_browser=True)]
            post_r = client.post(
                action,
                data={"token": token},
                headers={"User-Agent": USER_AGENT, "Referer": eff_url, "X-Requested-With": "XMLHttpRequest"},
            )
            data = _safe_json(post_r)
            if not isinstance(data, dict):
                gate2 = detect_captcha_or_challenge(post_r.text, post_r.status_code)
                return [_make_error_item(url, "Krakenfiles", gate2 or f"Krakenfiles returned non-JSON HTTP {post_r.status_code}", can_open_browser=True)]
            direct = str(data.get("url") or "").strip()
            if not direct:
                return [_make_error_item(url, "Krakenfiles", f"Krakenfiles returned: {data.get('status', 'no url')}", can_open_browser=True)]
            direct = urljoin(eff_url, direct)
            extra = {"Referer": eff_url}
            ck = _scoped_cookie_header(client, direct, eff_url, "krakenfiles.com")
            if ck:
                extra["Cookie"] = ck
            try:
                info = _call_probe_http(direct, extra_headers=extra, cookies=cookies, client=client, proxy_url=proxy_url)
                if info["is_html"] or info["status_code"] >= 400:
                    return [_make_error_item(url, "Krakenfiles", f"Krakenfiles CDN returned HTTP {info['status_code']} webpage — click 'Verify in App' to download.", can_open_browser=True)]
                return [
                    _make_direct_item(
                        url=url,
                        resolved_url=info["resolved_url"],
                        filename=info["filename"] or fname or "krakenfiles_download",
                        package_name="Krakenfiles",
                        size_bytes=int(info["content_length"] or 0),
                        supports_range=bool(info["supports_range"]),
                        content_type=info["content_type"],
                        extra_headers=_finalize_probed_headers(client, extra, direct, info["resolved_url"]),
                    )
                ]
            except Exception as exc:
                return [_make_error_item(url, "Krakenfiles", f"Krakenfiles probe failed: {_redact_proxy_error(str(exc), proxy_url)}", can_open_browser=True)]
    except HostCooldownDetected:
        raise
    except Exception as exc:
        return [_make_error_item(url, "Krakenfiles", f"Krakenfiles error: {_redact_proxy_error(str(exc), proxy_url)}")]


# ---------------- Workupload ----------------

def _resolve_workupload(
    url: str,
    cookies: Any = None,
    *,
    proxy_url: str | None = None,
    raise_on_cooldown: bool = False,
) -> list[GrabbedItem]:
    m = re.match(r"^/(?:file|start)/([a-zA-Z0-9]+)", urlparse(url).path)
    if not m:
        return []
    fid = m.group(1)
    try:
        with _make_resolver_client(
            proxy_url=proxy_url,
            target_url=url,
            follow_redirects=True,
            timeout=httpx.Timeout(15.0, connect=8.0),
            headers={"User-Agent": USER_AGENT},
            cookies=cookies,
        ) as client:
            direct_item, file_status, _file_eff, file_html = _fetch_html_or_direct(
                client,
                f"https://workupload.com/file/{fid}",
                "Workupload",
                headers=_browser_headers("https://workupload.com/"),
            )
            if direct_item is not None:
                return [direct_item]
            gate0 = detect_captcha_or_challenge(file_html, file_status)
            if gate0:
                return [_make_error_item(url, "Workupload", gate0, can_open_browser=True)]
            cd0 = _check_html_cooldown(file_html, "workupload", "Workupload", raise_on_cooldown=raise_on_cooldown)
            if cd0:
                return [_make_error_item(url, "Workupload", cd0, can_open_browser=True)]
            if file_status == 404:
                return [_make_error_item(url, "Workupload", "Workupload file not found (HTTP 404).", can_open_browser=False)]

            direct_start, start_status, start_eff, start_html = _fetch_html_or_direct(
                client,
                f"https://workupload.com/start/{fid}",
                "Workupload",
                headers=_browser_headers(f"https://workupload.com/file/{fid}"),
            )
            if direct_start is not None:
                return [direct_start]
            gate = detect_captcha_or_challenge(start_html, start_status)
            if gate:
                return [_make_error_item(url, "Workupload", gate, can_open_browser=True)]

            api_r = client.get(
                f"https://workupload.com/api/file/getDownloadServer/{fid}",
                headers={"Referer": start_eff, "X-Requested-With": "XMLHttpRequest"},
            )
            gate2 = detect_captcha_or_challenge(api_r.text, api_r.status_code)
            if gate2:
                return [_make_error_item(url, "Workupload", gate2, can_open_browser=True)]
            payload = _safe_json(api_r)
            if not isinstance(payload, dict):
                return [
                    _make_error_item(
                        url,
                        "Workupload",
                        "Workupload returned a human-verification / HTML challenge instead of a download server JSON.",
                        can_open_browser=True,
                    )
                ]
            direct = str(((payload.get("data") or {}).get("url")) or "").strip()
            if not direct:
                return [_make_error_item(url, "Workupload", "Workupload did not return a download server URL", can_open_browser=True)]
            cookie_str = _scoped_cookie_header(client, direct, start_eff, "workupload.com")
            extra = {"Referer": start_eff}
            if cookie_str:
                extra["Cookie"] = cookie_str
            info = _call_probe_http(direct, extra_headers=extra, cookies=cookies, client=client, proxy_url=proxy_url)
            if info["is_html"] or info["status_code"] >= 400:
                return [_make_error_item(url, "Workupload", "Workupload CDN returned a verification webpage — click 'Verify in App' to download.", can_open_browser=True)]
            return [
                _make_direct_item(
                    url=url,
                    resolved_url=info["resolved_url"],
                    filename=info["filename"],
                    package_name="Workupload",
                    size_bytes=int(info["content_length"] or 0),
                    supports_range=bool(info["supports_range"]),
                    content_type=info["content_type"],
                    extra_headers=_finalize_probed_headers(client, extra, direct, info["resolved_url"]),
                )
            ]
    except HostCooldownDetected:
        raise
    except Exception as exc:
        return [_make_error_item(url, "Workupload", f"Workupload error: {_redact_proxy_error(str(exc), proxy_url)}", can_open_browser=True)]


# ---------------- FuckingFast ----------------

def parse_fuckingfast_html(html_text: str) -> str | None:
    """Extract the direct download URL embedded in FuckingFast's page JS."""
    m = re.search(r"""window\.open\(\s*["'](https?://fuckingfast\.co/dl/[^"']+)["']""", html_text)
    if m:
        return m.group(1)
    m2 = re.search(r"""["'](https?://fuckingfast\.co/dl/[^"'\s<>]+)["']""", html_text)
    return m2.group(1) if m2 else None


def _resolve_fuckingfast(url: str, cookies: Any = None, *, proxy_url: str | None = None) -> list[GrabbedItem]:
    try:
        with _make_resolver_client(
            proxy_url=proxy_url,
            target_url=url,
            follow_redirects=True,
            timeout=httpx.Timeout(15.0, connect=8.0),
            headers={"User-Agent": USER_AGENT},
            cookies=cookies,
        ) as client:
            direct_item, status_code, eff_url, html_text = _fetch_html_or_direct(
                client, url, "FuckingFast", headers=_browser_headers(url)
            )
            if direct_item is not None:
                return [direct_item]
            gate = detect_captcha_or_challenge(html_text, status_code)
            if gate:
                return [_make_error_item(url, "FuckingFast", gate, can_open_browser=True)]
            direct = parse_fuckingfast_html(html_text)
            if not direct:
                return [_make_error_item(url, "FuckingFast", "Could not locate FuckingFast direct link on page", can_open_browser=True)]
            extra = {"Referer": eff_url}
            ck = _scoped_cookie_header(client, direct, eff_url, "fuckingfast.co")
            if ck:
                extra["Cookie"] = ck
            info = _call_probe_http(direct, extra_headers=extra, cookies=cookies, client=client, proxy_url=proxy_url)
            if info["is_html"] or info["status_code"] >= 400:
                return [_make_error_item(url, "FuckingFast", "FuckingFast returned a webpage instead of file — click 'Verify in App' to download.", can_open_browser=True)]
            return [
                _make_direct_item(
                    url=url,
                    resolved_url=info["resolved_url"],
                    filename=info["filename"],
                    package_name="FuckingFast",
                    size_bytes=int(info["content_length"] or 0),
                    supports_range=bool(info["supports_range"]),
                    content_type=info["content_type"],
                    extra_headers=_finalize_probed_headers(client, extra, direct, info["resolved_url"]),
                )
            ]
    except Exception as exc:
        return [_make_error_item(url, "FuckingFast", f"FuckingFast error: {_redact_proxy_error(str(exc), proxy_url)}")]


# ---------------- 1Fichier ----------------

def parse_1fichier_html(html_text: str, page_url: str, status_code: int = 200) -> tuple[str | None, str | None]:
    """Parse 1Fichier page; returns (direct_url, error_message)."""
    gate = detect_captcha_or_challenge(html_text, status_code)
    if gate:
        return None, gate
    soup = BeautifulSoup(html_text, "lxml")
    ok_btn = soup.select_one("a.ok.btn-general, a[href*='1fichier.com/c']")
    if ok_btn and ok_btn.get("href"):
        return urljoin(page_url, str(ok_btn["href"]).strip()), None
    wait_s = parse_host_cooldown_seconds(html_text, "1fichier")
    if wait_s is not None and wait_s > 0:
        return None, f"1Fichier free download cooldown active (wait {_format_wait_duration(wait_s)}) — retry later or use your browser."
    if "you must wait" in html_text.lower() or "please wait" in html_text.lower():
        wm = re.search(r"wait\s+(?:at\s+least\s+)?(\d+)\s*(minute|second)s?", html_text, re.IGNORECASE)
        if wm:
            return None, f"1Fichier free download cooldown active (wait {wm.group(1)} {wm.group(2).lower()}(s)) — retry later or use your browser."
        return None, "1Fichier free download cooldown timer is active — retry later or wait in your browser."
    adz = soup.find("input", {"name": "adz"})
    if adz:
        return None, "1Fichier requires clicking through its browser download page."
    return None, "Could not locate direct 1Fichier download link."


def _raise_if_1fichier_cooldown(html_text: str, *, raise_on_cooldown: bool) -> None:
    if not raise_on_cooldown or not html_text:
        return
    wait_s = parse_host_cooldown_seconds(html_text, "1fichier")
    if wait_s is not None and wait_s > 0:
        msg = (
            f"1Fichier free download cooldown active (wait {_format_wait_duration(wait_s)}) "
            "— retry later or use another route."
        )
        raise HostCooldownDetected("1fichier", wait_s, msg, exact=True)
    low = html_text.lower()
    if "you must wait" in low or "please wait" in low:
        msg = "1Fichier free download cooldown timer is active — retry later or wait in your browser."
        raise HostCooldownDetected("1fichier", 1800, msg, exact=False)


def _resolve_1fichier(
    url: str,
    cookies: Any = None,
    *,
    proxy_url: str | None = None,
    raise_on_cooldown: bool = False,
) -> list[GrabbedItem]:
    try:
        with _make_resolver_client(
            proxy_url=proxy_url,
            target_url=url,
            follow_redirects=True,
            timeout=httpx.Timeout(15.0, connect=8.0),
            headers={"User-Agent": USER_AGENT},
            cookies=cookies,
        ) as client:
            direct_item, status_code, eff_url, html_text = _fetch_html_or_direct(
                client, url, "1Fichier", headers=_browser_headers(url)
            )
            if direct_item is not None:
                return [direct_item]
            if status_code == 404:
                return [_make_error_item(url, "1Fichier", "1Fichier file not found (HTTP 404).", can_open_browser=False)]
            direct, err = parse_1fichier_html(html_text, eff_url, status_code=status_code)
            if not direct:
                _raise_if_1fichier_cooldown(html_text, raise_on_cooldown=raise_on_cooldown)
            if not direct and status_code < 400 and not detect_captcha_or_challenge(html_text, status_code):
                soup = BeautifulSoup(html_text, "lxml")
                adz_input = soup.find("input", {"name": "adz"})
                if adz_input is not None:
                    form = adz_input.find_parent("form") or soup.find("form")
                    post_data: dict[str, str] = {}
                    if form is not None:
                        for inp in form.find_all("input"):
                            iname = inp.get("name")
                            if iname:
                                post_data[str(iname)] = str(inp.get("value") or "")
                        action = urljoin(eff_url, str(form.get("action") or ""))
                    else:
                        post_data["adz"] = str(adz_input.get("value") or "")
                        action = eff_url
                    post_data.setdefault("dl_no_ssl", "on")
                    post_data.setdefault("dlinline", "on")
                    with client.stream(
                        "POST",
                        action,
                        data=post_data,
                        headers={"User-Agent": USER_AGENT, "Referer": eff_url},
                    ) as post_r:
                        post_info = extract_probe_info(post_r)
                        if not post_info["is_html"] and post_r.status_code < 400 and (
                            post_info["is_attachment"]
                            or (post_info["content_type"] and not post_info["content_type"].startswith("text/"))
                        ):
                            extra_p = {"Referer": eff_url}
                            ck_p = _scoped_cookie_header(client, post_info["resolved_url"], eff_url, "1fichier.com")
                            if ck_p:
                                extra_p["Cookie"] = ck_p
                            return [
                                _make_direct_item(
                                    url=url,
                                    resolved_url=post_info["resolved_url"],
                                    filename=post_info["filename"],
                                    package_name="1Fichier",
                                    size_bytes=int(post_info["content_length"] or 0),
                                    supports_range=bool(post_info["supports_range"]),
                                    content_type=post_info["content_type"],
                                    extra_headers=extra_p,
                                )
                            ]
                        eff_url = str(post_r.url) or eff_url
                        post_html = _read_bounded_text(post_r)
                        post_status = post_r.status_code
                    direct, err = parse_1fichier_html(post_html, eff_url, status_code=post_status)
                    if not direct:
                        _raise_if_1fichier_cooldown(post_html, raise_on_cooldown=raise_on_cooldown)
            if err or not direct:
                return [_make_error_item(url, "1Fichier", err or "1Fichier extraction failed", can_open_browser=True)]
            extra = {"Referer": eff_url}
            ck = _scoped_cookie_header(client, direct, eff_url, "1fichier.com")
            if ck:
                extra["Cookie"] = ck
            info = _call_probe_http(direct, extra_headers=extra, cookies=cookies, client=client, proxy_url=proxy_url)
            if info["is_html"] or info["status_code"] >= 400:
                return [_make_error_item(url, "1Fichier", "1Fichier returned a webpage instead of file — click 'Verify in App' to download.", can_open_browser=True)]
            return [
                _make_direct_item(
                    url=url,
                    resolved_url=info["resolved_url"],
                    filename=info["filename"],
                    package_name="1Fichier",
                    size_bytes=int(info["content_length"] or 0),
                    supports_range=bool(info["supports_range"]),
                    content_type=info["content_type"],
                    extra_headers=_finalize_probed_headers(client, extra, direct, info["resolved_url"]),
                )
            ]
    except HostCooldownDetected:
        raise
    except Exception as exc:
        return [_make_error_item(url, "1Fichier", f"1Fichier error: {_redact_proxy_error(str(exc), proxy_url)}")]


# ---------------- Filebin, GitLab, Codeberg, Bunkr/CyberDrop, Mega ----------------

def parse_filebin_response(data: dict[str, Any], bin_id: str) -> list[GrabbedItem]:
    """Parse a Filebin JSON bin payload into direct GrabbedItems."""
    files = data.get("files") or []
    items: list[GrabbedItem] = []
    for f in files:
        fname = sanitize_filename(str(f.get("filename") or "file"))
        dl_url = f"https://filebin.net/{bin_id}/{quote(fname)}"
        items.append(
            _make_direct_item(
                url=dl_url,
                resolved_url=dl_url,
                filename=fname,
                package_name=f"Filebin ({bin_id})",
                size_bytes=int(f.get("bytes") or 0),
                supports_range=True,
                content_type=str(f.get("content-type") or ""),
            )
        )
    return items


def _resolve_filebin(url: str, *, proxy_url: str | None = None) -> list[GrabbedItem]:
    parts = [p for p in urlparse(url).path.split("/") if p]
    if not parts:
        return []
    if len(parts) >= 2:
        return _resolve_generic_direct(url, "Filebin", **({"proxy_url": proxy_url} if proxy_url else {}))
    bin_id = parts[0]
    bin_url = f"https://filebin.net/{bin_id}"
    try:
        with _make_resolver_client(
            proxy_url=proxy_url,
            target_url=bin_url,
            follow_redirects=True,
            timeout=httpx.Timeout(12.0, connect=6.0),
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        ) as client:
            r = client.get(bin_url)
            if r.status_code == 200 and "json" in (r.headers.get("content-type") or "").lower():
                payload = _safe_json(r)
                items = parse_filebin_response(payload, bin_id) if isinstance(payload, dict) else []
                if items:
                    return items
    except Exception:
        pass
    return []


def _resolve_gitlab_codeberg(
    url: str,
    host_label: str,
    cookies: Any = None,
    *,
    proxy_url: str | None = None,
) -> list[GrabbedItem]:
    parsed = urlparse(url)
    direct = ""
    if "/-/blob/" in parsed.path:
        direct = url.replace("/-/blob/", "/-/raw/", 1)
    elif "/src/branch/" in parsed.path:
        direct = url.replace("/src/branch/", "/raw/branch/", 1)
    elif "/blob/" in parsed.path:
        direct = url.replace("/blob/", "/raw/", 1)
    if direct:
        res = _resolve_generic_direct(
            direct,
            host_label,
            cookies=cookies,
            orig_url=url,
            **({"proxy_url": proxy_url} if proxy_url else {}),
        )
        if res:
            return res
        return [_make_error_item(url, host_label, f"{host_label} returned a webpage or error instead of raw file.", can_open_browser=True)]
    return []


def _extract_bunkr_direct_media(soup: BeautifulSoup, eff_url: str) -> list[str]:
    direct_links: list[str] = []
    seen: set[str] = set()
    for sel, attr in (
        ("a#download-btn", "href"),
        ("a.ic-download-01", "href"),
        ("video source", "src"),
        ("img.max-h-full", "src"),
    ):
        for el in soup.select(sel):
            ref = str(el.get(attr) or "").strip()
            if not ref or ref.startswith("#"):
                continue
            abs_u = urljoin(eff_url, ref)
            p_low = (urlparse(abs_u).path or "").lower()
            if abs_u not in seen and abs_u.startswith(("http://", "https://")) and not p_low.startswith(("/f/", "/v/", "/i/")):
                seen.add(abs_u)
                direct_links.append(abs_u)
    return direct_links


def _resolve_bunkr_cyberdrop(
    url: str,
    host_label: str,
    cookies: Any = None,
    *,
    proxy_url: str | None = None,
) -> list[GrabbedItem]:
    try:
        with _make_resolver_client(
            proxy_url=proxy_url,
            target_url=url,
            follow_redirects=True,
            timeout=httpx.Timeout(15.0, connect=8.0),
            headers=_browser_headers(url),
            cookies=cookies,
        ) as client:
            direct_item, status_code, eff_url, html_text = _fetch_html_or_direct(client, url, host_label)
            if direct_item is not None:
                return [direct_item]
            gate = detect_captcha_or_challenge(html_text, status_code)
            if gate:
                return [_make_error_item(url, host_label, gate, can_open_browser=True)]
            soup = BeautifulSoup(html_text, "lxml")
            direct_links = _extract_bunkr_direct_media(soup, eff_url)
            if direct_links:
                return [
                    _make_direct_item(
                        url=url if len(direct_links) == 1 else link,
                        resolved_url=link,
                        filename=filename_from_url(link),
                        package_name=host_label,
                        supports_range=True,
                        extra_headers={"Referer": eff_url},
                    )
                    for link in direct_links[:50]
                ]

            # Album page: resolve /f/ item pages instead of staging raw HTML viewer pages
            item_pages: list[str] = []
            seen_pages: set[str] = set()
            for el in soup.select("a[href*='/f/']"):
                ref = str(el.get("href") or "").strip()
                if not ref or ref.startswith("#"):
                    continue
                abs_u = urljoin(eff_url, ref)
                if abs_u not in seen_pages and abs_u.startswith(("http://", "https://")):
                    seen_pages.add(abs_u)
                    item_pages.append(abs_u)

            if item_pages:
                title_el = soup.select_one("h1, title")
                album_pkg = sanitize_filename(
                    title_el.get_text(strip=True) if title_el else host_label,
                    host_label,
                )[:64]
                resolved_items: list[GrabbedItem] = []

                def _resolve_page(page_u: str) -> GrabbedItem | None:
                    try:
                        local_cookies = _clone_cookies(cookies)
                        with _make_resolver_client(
                            proxy_url=proxy_url,
                            target_url=page_u,
                            follow_redirects=True,
                            timeout=httpx.Timeout(12.0, connect=6.0),
                            headers=_browser_headers(eff_url),
                            cookies=local_cookies,
                        ) as sub_cli:
                            d_it, st, sub_eff, sub_html = _fetch_html_or_direct(sub_cli, page_u, album_pkg)
                            if d_it is not None:
                                return d_it
                            if st >= 400 or not sub_html:
                                return None
                            sub_links = _extract_bunkr_direct_media(BeautifulSoup(sub_html, "lxml"), sub_eff)
                            if sub_links:
                                dl = sub_links[0]
                                return _make_direct_item(
                                    url=page_u,
                                    resolved_url=dl,
                                    filename=filename_from_url(dl),
                                    package_name=album_pkg,
                                    supports_range=True,
                                    extra_headers={"Referer": sub_eff},
                                )
                    except Exception:
                        pass
                    return None

                batch = item_pages[:20]
                with ThreadPoolExecutor(max_workers=min(4, len(batch))) as pool:
                    futs_b = [pool.submit(contextvars.copy_context().run, _resolve_page, pg) for pg in batch]
                    for f_b in futs_b:
                        it = f_b.result()
                        if it is not None:
                            resolved_items.append(it)
                if resolved_items:
                    return resolved_items
                return [
                    _make_error_item(
                        url,
                        host_label,
                        f"{host_label} album items require browser verification — click 'Verify in App' to download.",
                        can_open_browser=True,
                    )
                ]
    except Exception:
        pass
    return []


# ---------------- Yandex Disk, pCloud, SwissTransfer, Modrinth ----------------

def parse_yandex_disk_resource(data: dict[str, Any], dl_href: str, url: str) -> list[GrabbedItem]:
    """Parse Yandex Disk public resource metadata + download href into GrabbedItem(s)."""
    rtype = str(data.get("type") or "")
    if rtype == "file" and dl_href:
        fname = sanitize_filename(str(data.get("name") or filename_from_url(dl_href) or "yandex_file"))
        return [
            _make_direct_item(
                url=url,
                resolved_url=dl_href,
                filename=fname,
                package_name="Yandex Disk",
                size_bytes=int(data.get("size") or 0),
                supports_range=True,
                content_type=str(data.get("mime_type") or ""),
            )
        ]
    embedded = (data.get("_embedded") or {}).get("items") or []
    pkg = sanitize_filename(str(data.get("name") or "Yandex Disk Folder"))
    items: list[GrabbedItem] = []
    for entry in embedded:
        if entry.get("type") != "file":
            continue
        f_url = str(entry.get("file") or "")
        if not f_url:
            continue
        fname = sanitize_filename(str(entry.get("name") or "file"))
        items.append(
            _make_direct_item(
                url=f_url,
                resolved_url=f_url,
                filename=fname,
                package_name=pkg,
                size_bytes=int(entry.get("size") or 0),
                supports_range=True,
                content_type=str(entry.get("mime_type") or ""),
            )
        )
    if items:
        return items
    if dl_href:
        fname = sanitize_filename(str(data.get("name") or "yandex_archive.zip"))
        return [
            _make_direct_item(
                url=url,
                resolved_url=dl_href,
                filename=fname,
                package_name="Yandex Disk",
                size_bytes=int(data.get("size") or 0),
                supports_range=True,
            )
        ]
    return []


def _resolve_yandex_disk(url: str, *, proxy_url: str | None = None) -> list[GrabbedItem]:
    api = "https://cloud-api.yandex.net/v1/disk/public/resources"
    try:
        with _make_resolver_client(
            proxy_url=proxy_url,
            target_url=api,
            follow_redirects=True,
            timeout=httpx.Timeout(15.0, connect=8.0),
            headers={"User-Agent": USER_AGENT},
        ) as client:
            meta_r = client.get(api, params={"public_key": url, "limit": 100})
            if meta_r.status_code != 200:
                return [_make_error_item(url, "Yandex Disk", f"Yandex Disk returned HTTP {meta_r.status_code}", can_open_browser=meta_r.status_code != 404)]
            data = _safe_json(meta_r)
            if not isinstance(data, dict):
                return [_make_error_item(url, "Yandex Disk", "Yandex Disk returned non-JSON response")]
            # Avoid redundant /download API call when folder metadata already has direct file links
            embedded_files = [
                e for e in ((data.get("_embedded") or {}).get("items") or [])
                if isinstance(e, dict) and e.get("type") == "file" and e.get("file")
            ]
            dl_href = ""
            if not embedded_files or str(data.get("type") or "") == "file":
                dl_r = client.get(f"{api}/download", params={"public_key": url})
                dl_json = _safe_json(dl_r) or {}
                dl_href = str(dl_json.get("href") or "") if (dl_r.status_code == 200 and isinstance(dl_json, dict)) else ""
            items = parse_yandex_disk_resource(data, dl_href, url)
            if items:
                return items
    except Exception as exc:
        return [_make_error_item(url, "Yandex Disk", f"Yandex Disk error: {_redact_proxy_error(str(exc), proxy_url)}")]
    return [_make_error_item(url, "Yandex Disk", "Could not locate downloadable Yandex Disk file")]


def parse_pcloud_json(payload: dict[str, Any], url: str, fallback_name: str = "") -> list[GrabbedItem]:
    """Parse pCloud getpublinkdownload JSON response into a direct GrabbedItem."""
    if payload.get("result") != 0:
        err = str(payload.get("error") or f"pCloud API error {payload.get('result')}")
        return [_make_error_item(url, "pCloud", err)]
    hosts = payload.get("hosts") or []
    path = str(payload.get("path") or "")
    if not hosts or not path:
        return []
    direct = f"https://{hosts[0]}{path}"
    fname = sanitize_filename(fallback_name or filename_from_url(path) or "pcloud_download")
    return [
        _make_direct_item(
            url=url,
            resolved_url=direct,
            filename=fname,
            package_name="pCloud",
            supports_range=True,
        )
    ]


def _resolve_pcloud(url: str, *, proxy_url: str | None = None) -> list[GrabbedItem]:
    parsed = urlparse(url)
    qs = parse_qs(parsed.query)
    code = (qs.get("code") or [""])[0]
    code_from_query = bool(code)
    if not code:
        m = re.search(r"/publink/show\?code=([^&]+)", url)
        if m:
            code = m.group(1)
            code_from_query = True
    if not code and parsed.path.strip("/"):
        tail = parsed.path.strip("/").split("/")[-1]
        if tail.lower() not in ("show", "publink"):
            code = tail
    try:
        with _make_resolver_client(
            proxy_url=proxy_url,
            target_url=url,
            follow_redirects=True,
            timeout=httpx.Timeout(15.0, connect=8.0),
            headers={"User-Agent": USER_AGENT},
        ) as client:
            fallback_name = ""
            api_host = "eapi.pcloud.com" if (parsed.hostname or "").lower().startswith("e.") else "api.pcloud.com"
            p_json: dict[str, Any] | None = None
            api_status = 0

            # Fast path: when ?code= is already present, query pCloud API directly without fetching HTML first
            if code and code_from_query:
                api_r = client.get(f"https://{api_host}/getpublinkdownload", params={"code": code})
                api_status = api_r.status_code
                cand_json = _safe_json(api_r)
                if isinstance(cand_json, dict) and cand_json.get("result") == 0:
                    p_json = cand_json

            if p_json is None:
                direct_item, status_code, eff_url, html_text = _fetch_html_or_direct(
                    client, url, "pCloud", headers=_browser_headers(url)
                )
                if direct_item is not None:
                    return [direct_item]
                eff_parsed = urlparse(eff_url or url)
                api_host = "eapi.pcloud.com" if (eff_parsed.hostname or "").lower().startswith("e.") else "api.pcloud.com"
                if status_code == 200:
                    if not code:
                        eff_qs = parse_qs(eff_parsed.query)
                        code = (eff_qs.get("code") or [""])[0]
                    if not code:
                        m_code = re.search(r'"code"\s*:\s*"([A-Za-z0-9]+)"', html_text)
                        if m_code:
                            code = m_code.group(1)
                    m_name = re.search(r'"name"\s*:\s*"([^"]+)"', html_text)
                    if m_name:
                        fallback_name = m_name.group(1)
                if not code:
                    return [_make_error_item(url, "pCloud", "Could not find pCloud share code", can_open_browser=True)]
                api_r = client.get(f"https://{api_host}/getpublinkdownload", params={"code": code})
                api_status = api_r.status_code
                cand_json = _safe_json(api_r)
                if isinstance(cand_json, dict):
                    p_json = cand_json

            if not isinstance(p_json, dict):
                return [_make_error_item(url, "pCloud", f"pCloud API returned HTTP {api_status}", can_open_browser=True)]
            items = parse_pcloud_json(p_json, url, fallback_name=fallback_name)
            if items and items[0].status == "ready":
                try:
                    info = _call_probe_http(items[0].resolved_url, client=client, proxy_url=proxy_url)
                    items[0].size_bytes = int(info["content_length"] or items[0].size_bytes)
                    items[0].supports_range = bool(info["supports_range"])
                    if info.get("has_content_disposition") and info["filename"]:
                        items[0].filename = info["filename"]
                    elif not items[0].filename and info["filename"]:
                        items[0].filename = info["filename"]
                except Exception:
                    pass
                return items
            return items or [_make_error_item(url, "pCloud", "pCloud returned no files", can_open_browser=True)]
    except Exception as exc:
        return [_make_error_item(url, "pCloud", f"pCloud error: {_redact_proxy_error(str(exc), proxy_url)}", can_open_browser=True)]


def parse_swisstransfer_json(payload: dict[str, Any], link_uuid: str, url: str) -> list[GrabbedItem]:
    """Parse SwissTransfer /api/links/{uuid} metadata payload."""
    data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
    container = data.get("container") or {}
    download_host = str(data.get("downloadHost") or "download.swisstransfer.com")
    files = container.get("files") or []
    pkg = sanitize_filename(str(container.get("message") or f"SwissTransfer ({link_uuid[:8]})"))
    items: list[GrabbedItem] = []
    for f in files:
        fid = str(f.get("UUID") or f.get("uuid") or "")
        fname = sanitize_filename(str(f.get("fileName") or "file"))
        if not fid:
            continue
        dl_url = f"https://{download_host}/api/download/{link_uuid}/{fid}"
        items.append(
            _make_direct_item(
                url=dl_url,
                resolved_url=dl_url,
                filename=fname,
                package_name=pkg,
                size_bytes=int(f.get("fileSizeInBytes") or f.get("size") or 0),
                supports_range=True,
                content_type=str(f.get("mimeType") or ""),
            )
        )
    return items


def _resolve_swisstransfer(url: str, *, proxy_url: str | None = None) -> list[GrabbedItem]:
    m = re.search(r"/d/([0-9a-fA-F-]+)", urlparse(url).path)
    if not m:
        return [_make_error_item(url, "SwissTransfer", "Could not extract SwissTransfer transfer UUID")]
    uuid = m.group(1)
    api_url = f"https://www.swisstransfer.com/api/links/{uuid}"
    try:
        with _make_resolver_client(
            proxy_url=proxy_url,
            target_url=api_url,
            follow_redirects=True,
            timeout=httpx.Timeout(15.0, connect=8.0),
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        ) as client:
            r = client.get(api_url)
            if r.status_code != 200:
                return [_make_error_item(url, "SwissTransfer", f"SwissTransfer API HTTP {r.status_code}", can_open_browser=r.status_code != 404)]
            s_json = _safe_json(r)
            if not isinstance(s_json, dict):
                return [_make_error_item(url, "SwissTransfer", "SwissTransfer returned non-JSON payload", can_open_browser=True)]
            items = parse_swisstransfer_json(s_json, uuid, url)
            if items:
                return items
    except Exception as exc:
        return [_make_error_item(url, "SwissTransfer", f"SwissTransfer error: {_redact_proxy_error(str(exc), proxy_url)}", can_open_browser=True)]
    return [_make_error_item(url, "SwissTransfer", "No downloadable files found in SwissTransfer link", can_open_browser=True)]


def parse_modrinth_versions(versions: list[dict[str, Any]], project_slug: str, url: str) -> list[GrabbedItem]:
    """Extract the primary release file from Modrinth /v2/project/{slug}/version payload."""
    if not versions:
        return []
    ver = versions[0]
    files = ver.get("files") or []
    primary = next((f for f in files if f.get("primary")), files[0] if files else None)
    if not primary or not primary.get("url"):
        return []
    fname = sanitize_filename(str(primary.get("filename") or filename_from_url(primary["url"])))
    return [
        _make_direct_item(
            url=url,
            resolved_url=str(primary["url"]),
            filename=fname,
            package_name=f"Modrinth ({project_slug})",
            size_bytes=int(primary.get("size") or 0),
            supports_range=True,
        )
    ]


def _resolve_modrinth(url: str, *, proxy_url: str | None = None) -> list[GrabbedItem]:
    parsed = urlparse(url)
    if parsed.hostname and parsed.hostname.startswith("cdn."):
        return _resolve_generic_direct(url, "Modrinth", **({"proxy_url": proxy_url} if proxy_url else {}))
    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) < 2:
        return []
    kind = parts[0].lower()
    if kind in ("user", "organization", "collection", "dashboard", "settings"):
        return []
    slug = parts[1]
    specific_ver_id = unquote(parts[3]) if (len(parts) >= 4 and parts[2].lower() == "version") else ""
    try:
        with _make_resolver_client(
            proxy_url=proxy_url,
            target_url=url,
            follow_redirects=True,
            timeout=httpx.Timeout(15.0, connect=8.0),
            headers={"User-Agent": USER_AGENT},
        ) as client:
            if specific_ver_id:
                enc_ver = quote(specific_ver_id, safe="")
                vr = client.get(f"https://api.modrinth.com/v2/version/{enc_ver}")
                if vr.status_code != 200:
                    vr = client.get(f"https://api.modrinth.com/v2/project/{quote(slug, safe='')}/version/{enc_ver}")
                if vr.status_code == 200:
                    v_obj = _safe_json(vr)
                    if isinstance(v_obj, dict):
                        items = parse_modrinth_versions([v_obj], slug, url)
                        if items:
                            return items
                return [_make_error_item(url, "Modrinth", f"Modrinth version '{specific_ver_id}' was not found.")]
            r = client.get(f"https://api.modrinth.com/v2/project/{quote(slug, safe='')}/version")
            if r.status_code == 200:
                vers = _safe_json(r)
                items = parse_modrinth_versions(vers, slug, url) if isinstance(vers, list) else []
                if items:
                    return items
    except Exception as exc:
        return [_make_error_item(url, "Modrinth", f"Modrinth error: {_redact_proxy_error(str(exc), proxy_url)}")]
    return []


# ---------------- Qiwi.gg, VikingFile, Send.cm, AnonDrop, Box, Mail.ru, DataNodes, Nextcloud ----------------

def parse_qiwigg_html(html_text: str, page_url: str) -> tuple[str | None, str]:
    """Extract direct CDN download URL and filename from a Qiwi.gg HTML page."""
    soup = BeautifulSoup(html_text, "lxml")
    title_el = soup.select_one("h1, .page_TextHeading__file, title")
    fname = sanitize_filename(title_el.get_text(strip=True)) if title_el else ""
    for sel in ("a#DownloadButton", "a[href*='spyderrock.com']", "a[href*='qiwi.lol']", "a[download]"):
        el = soup.select_one(sel)
        if el and el.get("href"):
            return urljoin(page_url, str(el["href"]).strip()), fname
    m = re.search(r"""https?://(?:spyderrock\.com|qiwi\.lol)/[^\s"'<>]+""", html_text)
    return (m.group(0), fname) if m else (None, fname)


def _resolve_qiwigg(url: str, cookies: Any = None, *, proxy_url: str | None = None) -> list[GrabbedItem]:
    try:
        with _make_resolver_client(
            proxy_url=proxy_url,
            target_url=url,
            follow_redirects=True,
            timeout=httpx.Timeout(15.0, connect=8.0),
            headers={"User-Agent": USER_AGENT},
            cookies=cookies,
        ) as client:
            direct_item, status_code, eff_url, html_text = _fetch_html_or_direct(
                client, url, "Qiwi.gg", headers=_browser_headers(url)
            )
            if direct_item is not None:
                return [direct_item]
            gate = detect_captcha_or_challenge(html_text, status_code)
            if gate:
                return [_make_error_item(url, "Qiwi.gg", gate, can_open_browser=True)]
            direct, fname = parse_qiwigg_html(html_text, eff_url)
            if not direct:
                return [_make_error_item(url, "Qiwi.gg", "Could not extract Qiwi.gg direct download URL", can_open_browser=True)]
            extra = {"Referer": eff_url}
            ck = _scoped_cookie_header(client, direct, eff_url, "qiwi.gg")
            if ck:
                extra["Cookie"] = ck
            info = _call_probe_http(direct, extra_headers=extra, cookies=cookies, client=client, proxy_url=proxy_url)
            if info["is_html"] or info["status_code"] >= 400:
                return [_make_error_item(url, "Qiwi.gg", "Qiwi.gg returned a webpage instead of the file — click 'Verify in App' to download.", can_open_browser=True)]
            return [
                _make_direct_item(
                    url=url,
                    resolved_url=info["resolved_url"],
                    filename=info["filename"] or fname or "qiwi_download",
                    package_name="Qiwi.gg",
                    size_bytes=int(info["content_length"] or 0),
                    supports_range=bool(info["supports_range"]),
                    content_type=info["content_type"],
                    extra_headers=_finalize_probed_headers(client, extra, direct, info["resolved_url"]),
                )
            ]
    except Exception as exc:
        return [_make_error_item(url, "Qiwi.gg", f"Qiwi.gg error: {_redact_proxy_error(str(exc), proxy_url)}", can_open_browser=True)]


def _resolve_sendcm_or_datanodes(
    url: str,
    label: str,
    cookies: Any = None,
    *,
    proxy_url: str | None = None,
    raise_on_cooldown: bool = False,
) -> list[GrabbedItem]:
    parsed = urlparse(url)
    fid = next((p for p in parsed.path.split("/") if p and len(p) >= 6), "")
    if not fid:
        return []
    hkey = host_key_from_url(url) or ("sendcm" if "send" in label.lower() else "datanodes")
    try:
        with _make_resolver_client(
            proxy_url=proxy_url,
            target_url=url,
            follow_redirects=True,
            timeout=httpx.Timeout(15.0, connect=8.0),
            headers={"User-Agent": USER_AGENT},
            cookies=cookies,
        ) as client:
            direct_item, status_code, page_eff_url, html_text = _fetch_html_or_direct(
                client, url, label, headers=_browser_headers(url)
            )
            if direct_item is not None:
                return [direct_item]
            gate = detect_captcha_or_challenge(html_text, status_code)
            if gate:
                return [_make_error_item(url, label, gate, can_open_browser=True)]
            # Check explicit XFS free-tier wait message on GET page if >= 30s or strong cooldown wording
            wait_pre = parse_host_cooldown_seconds(html_text, hkey)
            if wait_pre is not None and (wait_pre >= 30 or _STRONG_COOLDOWN_CONTEXT_RE.search(html_text)):
                cd_msg = _check_html_cooldown(html_text, hkey, label, raise_on_cooldown=raise_on_cooldown)
                if cd_msg:
                    return [_make_error_item(url, label, cd_msg, can_open_browser=True)]
            soup = BeautifulSoup(html_text, "lxml")
            form = soup.find("form", {"name": "F1"}) or soup.find("form")
            if form:
                data: dict[str, str] = {}
                for inp in form.find_all("input"):
                    name = inp.get("name")
                    if name:
                        data[str(name)] = str(inp.get("value") or "")
                action = urljoin(page_eff_url, str(form.get("action") or ""))
                post_r = client.post(
                    action,
                    data=data,
                    follow_redirects=False,
                    headers={"User-Agent": USER_AGENT, "Referer": page_eff_url},
                )
                loc = post_r.headers.get("location")
                if loc:
                    loc = urljoin(page_eff_url, loc)
                if loc and loc.startswith(("http://", "https://")):
                    extra = {"Referer": page_eff_url}
                    ck = _scoped_cookie_header(client, loc, page_eff_url, urlparse(page_eff_url).hostname or "")
                    if ck:
                        extra["Cookie"] = ck
                    info = _call_probe_http(loc, extra_headers=extra, cookies=cookies, client=client, proxy_url=proxy_url)
                    if info["is_html"] or info["status_code"] >= 400:
                        return [_make_error_item(url, label, f"{label} returned a webpage instead of the file — click 'Verify in App' to download.", can_open_browser=True)]
                    return [
                        _make_direct_item(
                            url=url,
                            resolved_url=info["resolved_url"],
                            filename=info["filename"],
                            package_name=label,
                            size_bytes=int(info["content_length"] or 0),
                            supports_range=bool(info["supports_range"]),
                            content_type=info["content_type"],
                            extra_headers=_finalize_probed_headers(client, extra, loc, info["resolved_url"]),
                        )
                    ]
                post_html = getattr(post_r, "text", "") or ""
                if post_html:
                    cd_post = _check_html_cooldown(post_html, hkey, label, raise_on_cooldown=raise_on_cooldown)
                    if cd_post:
                        return [_make_error_item(url, label, cd_post, can_open_browser=True)]
            cd_fallback = _check_html_cooldown(html_text, hkey, label, raise_on_cooldown=raise_on_cooldown)
            if cd_fallback:
                return [_make_error_item(url, label, cd_fallback, can_open_browser=True)]
            return [_make_error_item(url, label, f"{label} requires completing a browser gate or Debrid unrestriction.", can_open_browser=True)]
    except HostCooldownDetected:
        raise
    except Exception as exc:
        return [_make_error_item(url, label, f"{label} error: {_redact_proxy_error(str(exc), proxy_url)}", can_open_browser=True)]


def _resolve_box_or_mailru_or_viking(
    url: str,
    host: str,
    cookies: Any = None,
    *,
    proxy_url: str | None = None,
    raise_on_cooldown: bool = False,
) -> list[GrabbedItem]:
    try:
        with _make_resolver_client(
            proxy_url=proxy_url,
            target_url=url,
            follow_redirects=True,
            timeout=httpx.Timeout(15.0, connect=8.0),
            headers={"User-Agent": USER_AGENT},
            cookies=cookies,
        ) as client:
            direct_item, status_code, eff_url, html_text = _fetch_html_or_direct(
                client, url, host, headers=_browser_headers(url)
            )
            if direct_item is not None:
                return [direct_item]
            gate = detect_captcha_or_challenge(html_text, status_code)
            if gate:
                return [_make_error_item(url, host, gate, can_open_browser=True)]
            hkey = host_key_from_url(url) or host
            cd_msg = _check_html_cooldown(html_text, hkey, host, raise_on_cooldown=raise_on_cooldown)
            if cd_msg:
                return [_make_error_item(url, host, cd_msg, can_open_browser=True)]
            if "cloud.mail.ru" in host:
                m_disp = re.search(r'"weblink_get"\s*:\s*\[\s*\{\s*[^}]*"url"\s*:\s*"([^"]+)"', html_text)
                m_id = re.search(r"/public/([^?#]+)", url)
                if m_disp and m_id:
                    direct = f"{m_disp.group(1).rstrip('/')}/{m_id.group(1)}"
                    ck_m = _scoped_cookie_header(client, direct, eff_url, host)
                    extra_m = {"Cookie": ck_m} if ck_m else None
                    info = _call_probe_http(direct, extra_headers=extra_m, cookies=cookies, client=client, proxy_url=proxy_url)
                    if not info["is_html"] and info["status_code"] < 400:
                        return [
                            _make_direct_item(
                                url=url,
                                resolved_url=info["resolved_url"],
                                filename=info["filename"],
                                package_name="Mail.ru Cloud",
                                size_bytes=int(info["content_length"] or 0),
                                supports_range=bool(info["supports_range"]),
                                content_type=info["content_type"],
                                extra_headers=_finalize_probed_headers(client, extra_m, direct, info["resolved_url"]),
                            )
                        ]
            if "box.com" in host:
                m_fid = re.search(r'"typedID"\s*:\s*"f_(\d+)"', html_text)
                m_sname = re.search(r"/s/([a-zA-Z0-9]+)", url)
                if m_fid and m_sname:
                    parsed = urlparse(url)
                    direct = f"{parsed.scheme}://{parsed.netloc}/index.php?rm=box_download_shared_file&shared_name={m_sname.group(1)}&file_id=f_{m_fid.group(1)}"
                    ck_b = _scoped_cookie_header(client, direct, eff_url, host)
                    extra_b = {"Cookie": ck_b} if ck_b else None
                    info = _call_probe_http(direct, extra_headers=extra_b, cookies=cookies, client=client, proxy_url=proxy_url)
                    if not info["is_html"] and info["status_code"] < 400:
                        return [
                            _make_direct_item(
                                url=url,
                                resolved_url=info["resolved_url"],
                                filename=info["filename"],
                                package_name="Box",
                                size_bytes=int(info["content_length"] or 0),
                                supports_range=bool(info["supports_range"]),
                                content_type=info["content_type"],
                                extra_headers=_finalize_probed_headers(client, extra_b, direct, info["resolved_url"]),
                            )
                        ]
            soup = BeautifulSoup(html_text, "lxml")
            for sel in ("a#download-btn", "a#downloadButton", "a.download-btn", "a[download]", "a[href*='/dl/']"):
                el = soup.select_one(sel)
                if el and el.get("href"):
                    direct = urljoin(eff_url, str(el["href"]).strip())
                    extra = {"Referer": eff_url}
                    ck = _scoped_cookie_header(client, direct, eff_url, host)
                    if ck:
                        extra["Cookie"] = ck
                    info = _call_probe_http(direct, extra_headers=extra, cookies=cookies, client=client, proxy_url=proxy_url)
                    if not info["is_html"] and info["status_code"] < 400:
                        return [
                            _make_direct_item(
                                url=url,
                                resolved_url=info["resolved_url"],
                                filename=info["filename"],
                                package_name=host,
                                size_bytes=int(info["content_length"] or 0),
                                supports_range=bool(info["supports_range"]),
                                content_type=info["content_type"],
                                extra_headers=_finalize_probed_headers(client, extra, direct, info["resolved_url"]),
                            )
                        ]
    except HostCooldownDetected:
        raise
    except Exception as exc:
        return [_make_error_item(url, host, f"{host} error: {_redact_proxy_error(str(exc), proxy_url)}", can_open_browser=True)]
    return [_make_error_item(url, host, f"Could not extract direct download link from {host}.", can_open_browser=True)]


def parse_nextcloud_html(html_text: str, page_url: str) -> str | None:
    """Detect a Nextcloud / OwnCloud public share page and build its direct /download URL."""
    lower = html_text.lower()
    if not any(marker in lower for marker in ("nextcloud", "owncloud", "oc-dialog", "data-requesttoken", "sharingtoken")):
        return None
    parsed = urlparse(page_url)
    clean_path = parsed.path.rstrip("/")
    if not clean_path.endswith("/download"):
        return urlunparse(parsed._replace(path=f"{clean_path}/download", query=""))
    return page_url


def _resolve_nextcloud(url: str, cookies: Any = None, *, proxy_url: str | None = None) -> list[GrabbedItem]:
    try:
        with _make_resolver_client(
            proxy_url=proxy_url,
            target_url=url,
            follow_redirects=True,
            timeout=httpx.Timeout(12.0, connect=6.0),
            headers={"User-Agent": USER_AGENT},
            cookies=cookies,
        ) as client:
            direct_item, _status_code, eff_url, html_text = _fetch_html_or_direct(
                client, url, "Nextcloud", headers=_browser_headers(url)
            )
            if direct_item is not None:
                return [direct_item]
            direct = parse_nextcloud_html(html_text, eff_url)
            if not direct:
                return []
            ck_nc = _scoped_cookie_header(client, direct, eff_url, urlparse(eff_url).hostname or "")
            extra_nc = {"Cookie": ck_nc} if ck_nc else None
            info = _call_probe_http(direct, extra_headers=extra_nc, cookies=cookies, client=client, proxy_url=proxy_url)
            if not info["is_html"] and info["status_code"] < 400:
                return [
                    _make_direct_item(
                        url=url,
                        resolved_url=info["resolved_url"],
                        filename=info["filename"],
                        package_name="Nextcloud",
                        size_bytes=int(info["content_length"] or 0),
                        supports_range=bool(info["supports_range"]),
                        content_type=info["content_type"],
                        extra_headers=_finalize_probed_headers(client, extra_nc, direct, info["resolved_url"]),
                    )
                ]
    except Exception:
        pass
    return []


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


def resolve_file_host(
    url: str,
    *,
    debrid_provider: str = "none",
    debrid_api_key: str = "",
    cookies: Any = None,
    proxy_url: str | None = None,
    local_address: str | None = None,
    proxy_bypass_debrid: bool = True,
    raise_on_cooldown: bool = False,
) -> list[GrabbedItem] | None:
    """Resolve a known file-hosting URL into direct GrabbedItem(s), or None if not matched."""
    token = _RESOLVER_LOCAL_ADDRESS.set(str(local_address).strip() if local_address else None)
    try:
        return _resolve_file_host_inner(
            url,
            debrid_provider=debrid_provider,
            debrid_api_key=debrid_api_key,
            cookies=cookies,
            proxy_url=proxy_url,
            local_address=local_address,
            proxy_bypass_debrid=proxy_bypass_debrid,
            raise_on_cooldown=raise_on_cooldown,
        )
    finally:
        _RESOLVER_LOCAL_ADDRESS.reset(token)


def _resolve_file_host_inner(
    url: str,
    *,
    debrid_provider: str = "none",
    debrid_api_key: str = "",
    cookies: Any = None,
    proxy_url: str | None = None,
    local_address: str | None = None,
    proxy_bypass_debrid: bool = True,
    raise_on_cooldown: bool = False,
) -> list[GrabbedItem] | None:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    has_debrid = bool(debrid_provider and debrid_provider != "none" and debrid_api_key.strip())
    deb_proxy = proxy_url if not proxy_bypass_debrid else None

    if host in ("mega.nz", "mega.co.nz") or host.endswith((".mega.nz", ".mega.co.nz")):
        try:
            mega_kw: dict[str, Any] = {}
            if proxy_url:
                mega_kw["proxy_url"] = proxy_url
            if local_address:
                mega_kw["local_address"] = local_address
            if raise_on_cooldown:
                mega_kw["raise_on_cooldown"] = True
            try:
                return resolve_mega_url(url, **mega_kw)
            except TypeError as texc:
                if "local_address" not in str(texc):
                    raise
                mega_kw.pop("local_address", None)
                return resolve_mega_url(url, **mega_kw)
        except MegaQuotaExceeded as exc:
            if has_debrid:
                deb_mega = _call_unrestrict_debrid(
                    debrid_provider,
                    debrid_api_key,
                    url,
                    proxy_url=deb_proxy,
                )
                if deb_mega and deb_mega.status == "ready":
                    return [deb_mega]
            if raise_on_cooldown:
                raise HostCooldownDetected("mega", exc.wait_seconds, str(exc), exact=True) from exc
            return [_make_error_item(url, "MEGA", str(exc), can_open_browser=False)]

    # Premium/Captcha-heavy hosters handled via optional Debrid account (bypasses proxy unless proxy_bypass_debrid=False)
    if is_debrid_only_host(url):
        if has_debrid:
            item = _call_unrestrict_debrid(
                debrid_provider,
                debrid_api_key,
                url,
                proxy_url=deb_proxy,
            )
            if item:
                return [item]
        return [
            _make_error_item(
                url,
                host,
                f"{host} requires interactive verification (CAPTCHA/timer) or Debrid. Click 'Verify in App' to download cleanly with ad-blocking, or configure a Debrid key in Settings.",
                can_open_browser=True,
            )
        ]

    res: list[GrabbedItem] | None = None
    p_kw = {"proxy_url": proxy_url} if proxy_url else {}
    try:
        if host == "mediafire.com" or host.endswith(".mediafire.com"):
            res = _resolve_mediafire(url, cookies=cookies, raise_on_cooldown=raise_on_cooldown, **p_kw)
        elif host in ("drive.google.com", "docs.google.com", "drive.usercontent.google.com"):
            res = _resolve_gdrive(url, cookies=cookies, **p_kw)
        elif host == "gofile.io" or host.endswith(".gofile.io"):
            res = _resolve_gofile(url, cookies=cookies, **p_kw)
        elif host in ("pixeldrain.com", "www.pixeldrain.com"):
            res = _resolve_pixeldrain(url, cookies=cookies, raise_on_cooldown=raise_on_cooldown, **p_kw)
        elif host == "archive.org" or host.endswith(".archive.org"):
            res = _resolve_archive_org(url, **p_kw) or None
        elif host == "krakenfiles.com" or host.endswith(".krakenfiles.com"):
            res = _resolve_krakenfiles(url, cookies=cookies, raise_on_cooldown=raise_on_cooldown, **p_kw)
        elif host == "workupload.com" or host.endswith(".workupload.com"):
            res = _resolve_workupload(url, cookies=cookies, raise_on_cooldown=raise_on_cooldown, **p_kw)
        elif host == "fuckingfast.co" or host.endswith(".fuckingfast.co"):
            res = _resolve_fuckingfast(url, cookies=cookies, **p_kw)
        elif host == "1fichier.com" or host.endswith(".1fichier.com"):
            res = _resolve_1fichier(url, cookies=cookies, raise_on_cooldown=raise_on_cooldown, **p_kw)
        elif host == "filebin.net" or host.endswith(".filebin.net"):
            res = _resolve_filebin(url, **p_kw) or None
        elif host in ("catbox.moe", "files.catbox.moe", "litterbox.catbox.moe", "0x0.st", "transfer.sh", "uguu.se", "pomf2.lain.la", "qu.ax", "bashupload.com", "temp.sh"):
            res = _resolve_generic_direct(url, host, cookies=cookies, **p_kw) or None
        elif host in ("github.com", "www.github.com"):
            res = _resolve_github(url, **p_kw) or None
        elif host == "gitlab.com" or host.endswith(".gitlab.com"):
            res = _resolve_gitlab_codeberg(url, "GitLab", cookies=cookies, **p_kw) or None
        elif host == "codeberg.org":
            res = _resolve_gitlab_codeberg(url, "Codeberg", cookies=cookies, **p_kw) or None
        elif host == "sourceforge.net" or host.endswith(".sourceforge.net"):
            res = _resolve_sourceforge(url, **p_kw) or None
        elif host == "buzzheavier.com" or host.endswith(".buzzheavier.com"):
            res = _resolve_buzzheavier(url, cookies=cookies, raise_on_cooldown=raise_on_cooldown, **p_kw) or None
        elif _is_bunkr_or_cyberdrop(host):
            label = "Bunkr" if "bunkr" in host else "CyberDrop"
            res = _resolve_bunkr_cyberdrop(url, label, cookies=cookies, **p_kw) or None
        elif (host == "dropbox.com" or host.endswith(".dropbox.com")) and ("/s/" in parsed.path or "/scl/fi/" in parsed.path):
            qs = parse_qs(parsed.query, keep_blank_values=True)
            qs["dl"] = ["1"]
            direct = urlunparse(parsed._replace(query=urlencode(qs, doseq=True)))
            res = _resolve_generic_direct(direct, "Dropbox", cookies=cookies, orig_url=url, **p_kw) or [
                _make_error_item(
                    url,
                    "Dropbox",
                    "Dropbox returned a webpage instead of a downloadable file — click 'Verify in App' to download.",
                    can_open_browser=True,
                )
            ]
        elif host == "huggingface.co" and "/blob/" in parsed.path:
            direct = url.replace("/blob/", "/resolve/", 1)
            res = _resolve_generic_direct(direct, "HuggingFace", cookies=cookies, orig_url=url, **p_kw) or [
                _make_error_item(
                    url,
                    "HuggingFace",
                    "HuggingFace returned a webpage instead of a downloadable file — click 'Verify in App' to download.",
                    can_open_browser=True,
                )
            ]
        elif host in ("onedrive.live.com", "1drv.ms"):
            direct = url
            if host == "1drv.ms":
                try:
                    p_short = _call_probe_http(url, cookies=cookies, proxy_url=proxy_url)
                    if not p_short["is_html"] and p_short["status_code"] < 400:
                        res = [
                            _make_direct_item(
                                url=url,
                                resolved_url=p_short["resolved_url"],
                                filename=p_short["filename"],
                                package_name="OneDrive",
                                size_bytes=int(p_short["content_length"] or 0),
                                supports_range=bool(p_short["supports_range"]),
                                content_type=p_short["content_type"],
                            )
                        ]
                    else:
                        direct = str(p_short.get("resolved_url") or url)
                except Exception:
                    direct = url
            if res is None:
                p_dir = urlparse(direct)
                if (p_dir.hostname or "").lower() == "onedrive.live.com" and "download=1" not in p_dir.query:
                    sep = "&" if p_dir.query else ""
                    direct = urlunparse(p_dir._replace(query=f"{p_dir.query}{sep}download=1"))
                res = _resolve_generic_direct(direct, "OneDrive", cookies=cookies, orig_url=url, **p_kw) or None
        elif host in ("disk.yandex.com", "disk.yandex.ru", "yadi.sk"):
            res = _resolve_yandex_disk(url, **p_kw)
        elif "pcloud.link" in host or host == "pcloud.com" or host.endswith(".pcloud.com"):
            res = _resolve_pcloud(url, **p_kw)
        elif host in ("swisstransfer.com", "www.swisstransfer.com"):
            res = _resolve_swisstransfer(url, **p_kw)
        elif host in ("modrinth.com", "www.modrinth.com", "cdn.modrinth.com"):
            res = _resolve_modrinth(url, **p_kw) or None
        elif host == "qiwi.gg" or host.endswith(".qiwi.gg"):
            res = _resolve_qiwigg(url, cookies=cookies, **p_kw)
        elif host in ("send.cm", "www.send.cm", "send.now", "www.send.now"):
            res = _resolve_sendcm_or_datanodes(url, "Send.cm", cookies=cookies, raise_on_cooldown=raise_on_cooldown, **p_kw)
        elif host in ("datanodes.to", "www.datanodes.to"):
            res = _resolve_sendcm_or_datanodes(url, "DataNodes", cookies=cookies, raise_on_cooldown=raise_on_cooldown, **p_kw)
        elif (
            host in ("anondrop.net", "www.anondrop.net", "box.com", "cloud.mail.ru")
            or host.endswith(".box.com")
            or _is_viking_mirror(host)
        ):
            res = _resolve_box_or_mailru_or_viking(url, host, cookies=cookies, raise_on_cooldown=raise_on_cooldown, **p_kw)
        elif _looks_like_nextcloud_url(parsed):
            res = _resolve_nextcloud(url, cookies=cookies, **p_kw) or None
    except HostCooldownDetected as cd_exc:
        if has_debrid:
            debrid_item = _call_unrestrict_debrid(
                debrid_provider,
                debrid_api_key,
                url,
                proxy_url=deb_proxy,
            )
            if debrid_item and debrid_item.status == "ready":
                return [debrid_item]
        if raise_on_cooldown:
            raise
        return [_make_error_item(url, host or cd_exc.host_key, str(cd_exc), can_open_browser=True)]

    # Optional Debrid fallback when a free host hits a CAPTCHA/cooldown gate (skip for permanent 404/deleted items)
    if (
        res
        and len(res) == 1
        and res[0].status == "error"
        and res[0].can_open_browser
        and has_debrid
    ):
        debrid_item = _call_unrestrict_debrid(
            debrid_provider,
            debrid_api_key,
            url,
            proxy_url=deb_proxy,
        )
        if debrid_item and debrid_item.status == "ready":
            return [debrid_item]

    return res
