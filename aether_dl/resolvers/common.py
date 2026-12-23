# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Shared HTTP client/probe plumbing, HTML cooldown detection, cookie scoping & item builders for filehost resolvers."""

from __future__ import annotations

import contextvars
import copy
import html as html_lib
import http.cookiejar
from pathlib import Path
import re
import time
from typing import Any
from urllib.parse import urlparse

import httpx

from .. import net_utils as _net_utils
from ..debrid import DEBRID_ONLY_DOMAINS
from ..fs_io import _resolve_facade_attr
from ..models import GrabbedItem
from ..net_utils import (
    LoopbackRedirectBlocked,
    USER_AGENT,
    _cookie_scope_domain,
    callable_accepts_kwarg,
    extract_probe_info,
    filename_from_url,
    infer_category,
    is_internal_url as _is_internal_url,
    is_loopback_url as _is_loopback_url,
    normalize_proxy_url as _normalize_proxy_url,
    probe_http,
)
from ..quotas import host_key_from_url

_ORIG_PROBE_HTTP = probe_http
_ORIG_HTTPX = httpx


def _hr_attr(attr_name: str, local_val: Any, orig_val: Any, source_module: Any = None) -> Any:
    return _resolve_facade_attr("aether_dl.host_resolvers", attr_name, local_val, orig_val, source_module)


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
        (?:\d{1,2}:\d{2}(?::\d{2})?)(?!\d)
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


_RESOLVER_LOCAL_ADDRESS: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "aether_resolver_local_address", default=None
)
_RESOLVER_RAISE_ON_TRANSPORT: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "aether_resolver_raise_on_transport", default=False
)


_RESOLVER_ORIGIN_URL: contextvars.ContextVar[str] = contextvars.ContextVar("aether_resolver_origin_url", default="")


def _is_remote_to_loopback(src_url: str, dst_url: str) -> bool:
    """Return True for a forbidden public -> loopback/internal transition (`src_url` remote, `dst_url` internal)."""
    return bool(dst_url) and bool(src_url) and _is_internal_url(str(dst_url)) and not _is_internal_url(str(src_url))


def _loopback_guard_hooks(origin_url: str) -> dict[str, Any]:
    """httpx Client kwargs installing a request hook that rejects every hop (incl. redirects) to loopback or
    internal addresses when `origin_url` is remote, so remote pages can never steer requests at internal services."""
    if not origin_url or _is_internal_url(str(origin_url)):
        return {}

    def _guard(request: httpx.Request) -> None:
        if _is_internal_url(str(request.url)):
            raise LoopbackRedirectBlocked(
                "Blocked redirect from a remote URL to a loopback or internal network address",
                request=request,
            )

    return {"event_hooks": {"request": [_guard]}}


def _guard_resolved_items(origin_url: str, items: list[GrabbedItem] | None) -> list[GrabbedItem] | None:
    """Replace resolver outputs pointing a remote origin at loopback or internal addresses with error items."""
    if not items or not origin_url or _is_internal_url(origin_url):
        return items
    out: list[GrabbedItem] = []
    for it in items:
        resolved_dst = str(getattr(it, "resolved_url", "") or "")
        item_dst = str(getattr(it, "url", "") or "")
        if it.status != "error" and (
            _is_remote_to_loopback(origin_url, resolved_dst) or _is_remote_to_loopback(origin_url, item_dst)
        ):
            out.append(
                _make_error_item(
                    origin_url,
                    it.package_name or "File Host",
                    "Blocked: the remote link resolved to a local (loopback) or internal network address.",
                    can_open_browser=False,
                )
            )
        else:
            out.append(it)
    return out


def _maybe_reraise_transport_error(exc: Exception, *, raise_on_cooldown: bool = False) -> None:
    """Propagate proxy/connect transport failures during engine download resolution so route failover & quarantine trigger."""
    if (raise_on_cooldown or _RESOLVER_RAISE_ON_TRANSPORT.get()) and isinstance(
        exc, (httpx.ProxyError, httpx.ConnectError, httpx.ConnectTimeout)
    ):
        raise exc


def _make_resolver_client(
    *,
    proxy_url: str | None = None,
    local_address: str | None = None,
    target_url: str = "",
    **kwargs: Any,
) -> httpx.Client:
    """Create an httpx.Client using `proxy_url` or `local_address` (delegating to net_utils.make_http_client when present)."""
    eff_local = local_address if local_address is not None else _RESOLVER_LOCAL_ADDRESS.get()
    guard_kw = _loopback_guard_hooks(_RESOLVER_ORIGIN_URL.get())
    if guard_kw:
        guard_hooks = guard_kw["event_hooks"]["request"]
        existing_hooks = kwargs.get("event_hooks")
        merged_hooks: dict[str, list[Any]] = {}
        if isinstance(existing_hooks, dict):
            for hk, hlist in existing_hooks.items():
                merged_hooks[hk] = list(hlist) if isinstance(hlist, (list, tuple)) else []
        req_hooks = merged_hooks.get("request") or []
        merged_hooks["request"] = [*guard_hooks, *req_hooks]
        kwargs["event_hooks"] = merged_hooks
    eff_httpx = _hr_attr("httpx", httpx, _ORIG_HTTPX)
    fn = getattr(_net_utils, "make_http_client", None)
    if callable(fn) and getattr(_net_utils, "httpx", None) is eff_httpx:
        if eff_local:
            return fn(proxy_url=proxy_url, local_address=eff_local, target_url=target_url, **kwargs)
        return fn(proxy_url=proxy_url, target_url=target_url, **kwargs)
    if target_url and _is_loopback_url(target_url):
        kwargs["proxy"] = None
        kwargs["trust_env"] = False
        return eff_httpx.Client(**kwargs)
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
        kwargs["transport"] = eff_httpx.HTTPTransport(**t_kw)
        kwargs["proxy"] = None
        kwargs["trust_env"] = False
    return eff_httpx.Client(**kwargs)


def _call_probe_http(
    url: str,
    *,
    proxy_url: str | None = None,
    local_address: str | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    """Invoke `probe_http` forwarding `proxy_url` / `local_address` safely across mocks and signatures."""
    origin_u = _RESOLVER_ORIGIN_URL.get()
    if _is_remote_to_loopback(origin_u, url):
        raise LoopbackRedirectBlocked("Blocked resolver URL pointing a remote link at a loopback or internal network address")
    probe_fn = _hr_attr("probe_http", probe_http, _ORIG_PROBE_HTTP, "aether_dl.net_utils")
    norm_proxy = _normalize_proxy_url(proxy_url)
    eff_local = str((local_address if local_address is not None else _RESOLVER_LOCAL_ADDRESS.get()) or "").strip() or None
    if norm_proxy or eff_local:
        extra_kw: dict[str, Any] = {}
        if norm_proxy and callable_accepts_kwarg(probe_fn, "proxy_url"):
            extra_kw["proxy_url"] = norm_proxy
        if eff_local and callable_accepts_kwarg(probe_fn, "local_address"):
            extra_kw["local_address"] = eff_local
        if (norm_proxy and "proxy_url" not in extra_kw) or (eff_local and "local_address" not in extra_kw):
            if kwargs.get("client") is None:
                with _call_make_resolver_client(
                    proxy_url=norm_proxy,
                    local_address=eff_local,
                    target_url=url,
                    follow_redirects=True,
                    timeout=httpx.Timeout(12.0, connect=8.0),
                ) as tmp_cli:
                    res = probe_fn(url, **{**kwargs, "client": tmp_cli})
                    if isinstance(res, dict) and _is_remote_to_loopback(origin_u, str(res.get("resolved_url") or "")):
                        raise LoopbackRedirectBlocked(
                            "Blocked redirect from a remote URL to a loopback or internal network address"
                        )
                    return res
        res = probe_fn(url, **extra_kw, **kwargs)  # type: ignore[call-arg]
    else:
        res = probe_fn(url, **kwargs)
    if isinstance(res, dict) and _is_remote_to_loopback(origin_u, str(res.get("resolved_url") or "")):
        raise LoopbackRedirectBlocked("Blocked redirect from a remote URL to a loopback or internal network address")
    return res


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
            raw_dom = str(getattr(c, "domain", "") or "").lower()
            dom = raw_dom.lstrip(".")
            if not dom:
                continue
            is_host_only = not (
                getattr(c, "domain_initial_dot", False)
                or raw_dom.startswith(".")
                or getattr(c, "domain_specified", False)
            )
            host_matches = (
                (lambda h, d=dom: h == d)
                if is_host_only
                else (lambda h, d=dom: h == d or h.endswith(f".{d}"))
            )
            if not any(host_matches(h) for h in allowed_hosts):
                continue
            exp = getattr(c, "expires", None)
            if exp is not None and exp < now_ts:
                continue
            if getattr(c, "secure", False) and not target_is_https:
                continue
            cpath = str(getattr(c, "path", "/") or "/")
            matches_target_host = bool(target_host and host_matches(target_host))
            if matches_target_host:
                if cpath != "/" and not (
                    target_path == cpath or target_path.startswith(cpath.rstrip("/") + "/")
                ):
                    continue
            elif cpath != "/":
                # When matching only via extra_hosts (e.g. parent page host), skip path-scoped cookies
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
    origin_u = _RESOLVER_ORIGIN_URL.get()
    if _is_remote_to_loopback(origin_u, url):
        raise LoopbackRedirectBlocked("Blocked resolver URL pointing a remote link at a loopback or internal network address")
    with client.stream("GET", url, headers=headers) as resp:
        info = extract_probe_info(resp)
        if _is_remote_to_loopback(origin_u, str(resp.url)) or _is_remote_to_loopback(
            origin_u, str(info.get("resolved_url") or "")
        ):
            raise LoopbackRedirectBlocked(
                "Blocked redirect from a remote URL to a loopback or internal network address"
            )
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



_ORIG_MAKE_RESOLVER_CLIENT = _make_resolver_client


def _call_make_resolver_client(**kwargs: Any) -> httpx.Client:
    fn = _hr_attr(
        "_make_resolver_client",
        _make_resolver_client,
        _ORIG_MAKE_RESOLVER_CLIENT,
        "aether_dl.resolvers.common",
    )
    return fn(**kwargs)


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
    except LoopbackRedirectBlocked:
        raise
    except Exception as exc:
        _maybe_reraise_transport_error(exc)
    return []

