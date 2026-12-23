# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Dedicated direct file-hoster resolvers (MediaFire, GoFile, Pixeldrain, Buzzheavier, KrakenFiles, Workupload, FuckingFast, 1Fichier, Qiwi, Send.cm, DataNodes)."""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import contextvars
import html as html_lib
import json
import re
import sys
import threading
import time
from typing import Any
from urllib.parse import quote, urljoin, urlparse

import httpx
from bs4 import BeautifulSoup

from ..models import GrabbedItem
from ..net_utils import (
    USER_AGENT,
    callable_accepts_kwarg,
    detect_captcha_or_challenge,
    extract_probe_info,
    filename_from_url,
    normalize_proxy_url as _normalize_proxy_url,
    redact_proxy_error as _redact_proxy_error,
    sanitize_filename,
)
from ..quotas import host_key_from_url
from .common import (
    HostCooldownDetected,
    LoopbackRedirectBlocked,
    _STRONG_COOLDOWN_CONTEXT_RE,
    _browser_headers,
    _call_make_resolver_client as _make_resolver_client,
    _call_probe_http,
    _check_html_cooldown,
    _clone_cookies,
    _fetch_html_or_direct,
    _finalize_probed_headers,
    _format_wait_duration,
    _hr_attr,
    _make_direct_item,
    _make_error_item,
    _maybe_reraise_transport_error,
    _read_bounded_text,
    _safe_json,
    _scoped_cookie_header,
    parse_host_cooldown_seconds,
)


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
    except LoopbackRedirectBlocked:
        return _make_error_item(
            url,
            "MediaFire",
            "Blocked: the remote link redirects to a local (loopback) or internal network address.",
            can_open_browser=False,
        )
    except Exception as exc:
        _maybe_reraise_transport_error(exc, raise_on_cooldown=raise_on_cooldown)
        return _make_error_item(
            url,
            "MediaFire",
            f"MediaFire probe failed: {_redact_proxy_error(str(exc), proxy_url)}",
            can_open_browser=True,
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
                                mf_file_fn = _hr_attr(
                                    "_resolve_mediafire_file",
                                    _resolve_mediafire_file,
                                    _ORIG_RESOLVE_MEDIAFIRE_FILE,
                                    "aether_dl.resolvers.filehosters",
                                )
                                mf_kw: dict[str, Any] = {"cookies": local_cookies, "proxy_url": proxy_url}
                                if callable_accepts_kwarg(mf_file_fn, "raise_on_cooldown"):
                                    mf_kw["raise_on_cooldown"] = raise_on_cooldown
                                resolved_item = mf_file_fn(file_page, sub_cli, **mf_kw)
                        except HostCooldownDetected:
                            raise
                        except LoopbackRedirectBlocked:
                            return _make_error_item(
                                file_page,
                                f"MediaFire ({folder_key})",
                                "Blocked: the remote link redirects to a local (loopback) or internal network address.",
                                can_open_browser=False,
                            )
                        except Exception as exc:
                            _maybe_reraise_transport_error(exc, raise_on_cooldown=raise_on_cooldown)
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
            except LoopbackRedirectBlocked:
                return [
                    _make_error_item(
                        url,
                        "MediaFire",
                        "Blocked: the remote link redirects to a local (loopback) or internal network address.",
                        can_open_browser=False,
                    )
                ]
            except Exception as exc:
                _maybe_reraise_transport_error(exc, raise_on_cooldown=raise_on_cooldown)
                return [_make_error_item(url, "MediaFire", f"MediaFire folder error: {_redact_proxy_error(str(exc), proxy_url)}")]

        mf_file_fn = _hr_attr(
            "_resolve_mediafire_file",
            _resolve_mediafire_file,
            _ORIG_RESOLVE_MEDIAFIRE_FILE,
            "aether_dl.resolvers.filehosters",
        )
        try:
            return [
                mf_file_fn(
                    url, client, cookies=cookies, proxy_url=proxy_url, raise_on_cooldown=raise_on_cooldown
                )
            ]
        except LoopbackRedirectBlocked:
            return [
                _make_error_item(
                    url,
                    "MediaFire",
                    "Blocked: the remote link redirects to a local (loopback) or internal network address.",
                    can_open_browser=False,
                )
            ]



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
_GOFILE_LAST_SYNCED: dict[str, tuple[float, str]] = {
    "_GOFILE_WT_CACHE": _GOFILE_WT_CACHE,
    "_GOFILE_TOKEN_CACHE": _GOFILE_TOKEN_CACHE,
}
_GOFILE_PROXY_TOKEN_CACHE: dict[str, tuple[float, str]] = {}
_GOFILE_PROXY_CACHE_MAX = 64
_ORIG_GOFILE_PROXY_CACHE_MAX = _GOFILE_PROXY_CACHE_MAX
_GOFILE_TOKEN_TTL = 600.0


def _sync_gofile_cache_attr(attr_name: str, val: tuple[float, str]) -> None:
    globals()[attr_name] = val
    _GOFILE_LAST_SYNCED[attr_name] = val
    for mod_name in ("aether_dl.host_resolvers", "aether_dl.resolvers"):
        mod = sys.modules.get(mod_name)
        if mod is not None:
            setattr(mod, attr_name, val)


def _read_gofile_cache_attr(attr_name: str, cur_val: tuple[float, str]) -> tuple[float, str]:
    baseline = _GOFILE_LAST_SYNCED.get(attr_name, cur_val)
    if cur_val != baseline:
        _sync_gofile_cache_attr(attr_name, cur_val)
        return cur_val
    for mod_name in ("aether_dl.host_resolvers", "aether_dl.resolvers"):
        mod = sys.modules.get(mod_name)
        if mod is not None:
            ext_val = getattr(mod, attr_name, baseline)
            if isinstance(ext_val, tuple) and len(ext_val) == 2 and ext_val != baseline:
                _sync_gofile_cache_attr(attr_name, ext_val)
                return ext_val
    return cur_val


def _get_gofile_token(
    client: httpx.Client,
    *,
    force_refresh: bool = False,
    proxy_url: str | None = None,
) -> tuple[str, str]:
    """Acquire or reuse a cached GoFile guest token (10 min TTL, bounded & isolated per proxy route); returns (token, error_msg)."""
    norm_proxy = _normalize_proxy_url(proxy_url) or ""
    max_proxy_cache = max(
        1,
        int(
            _hr_attr(
                "_GOFILE_PROXY_CACHE_MAX",
                _GOFILE_PROXY_CACHE_MAX,
                _ORIG_GOFILE_PROXY_CACHE_MAX,
                "aether_dl.resolvers.filehosters",
            )
        ),
    )
    now = time.monotonic()
    if not force_refresh:
        with _GOFILE_TOKEN_LOCK:
            if norm_proxy and _GOFILE_PROXY_TOKEN_CACHE:
                expired = [
                    k for k, (ts_v, _tk) in _GOFILE_PROXY_TOKEN_CACHE.items() if (now - ts_v) >= _GOFILE_TOKEN_TTL
                ]
                for k in expired:
                    _GOFILE_PROXY_TOKEN_CACHE.pop(k, None)
            cur_tok_cache = _read_gofile_cache_attr("_GOFILE_TOKEN_CACHE", _GOFILE_TOKEN_CACHE)
            ts, tok = _GOFILE_PROXY_TOKEN_CACHE.get(norm_proxy, (0.0, "")) if norm_proxy else cur_tok_cache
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
            while len(_GOFILE_PROXY_TOKEN_CACHE) > max_proxy_cache:
                oldest_k = min(_GOFILE_PROXY_TOKEN_CACHE, key=lambda k: _GOFILE_PROXY_TOKEN_CACHE[k][0])
                _GOFILE_PROXY_TOKEN_CACHE.pop(oldest_k, None)
        else:
            _sync_gofile_cache_attr("_GOFILE_TOKEN_CACHE", (now_store, token))
    return token, ""


def _get_gofile_wt(client: httpx.Client, *, force_refresh: bool = False) -> str:
    now = time.monotonic()
    with _GOFILE_WT_LOCK:
        ts, val = _read_gofile_cache_attr("_GOFILE_WT_CACHE", _GOFILE_WT_CACHE)
        if not force_refresh and ts > 0.0 and (now - ts) < 3600.0:
            return val
    fetched = False
    try:
        r = client.get("https://gofile.io/dist/js/config.js", timeout=6.0)
        if r.status_code == 200:
            m = re.search(r"""wt\s*[:=]\s*["']([A-Za-z0-9_-]{8,32})["']""", r.text)
            if m:
                val = m.group(1)
                fetched = True
    except LoopbackRedirectBlocked:
        raise
    except Exception as exc:
        _maybe_reraise_transport_error(exc)
    if fetched:
        with _GOFILE_WT_LOCK:
            _sync_gofile_cache_attr("_GOFILE_WT_CACHE", (now, val))
    return val


_ORIG_RESOLVE_MEDIAFIRE_FILE = _resolve_mediafire_file
_ORIG_GET_GOFILE_TOKEN = _get_gofile_token
_ORIG_GET_GOFILE_WT = _get_gofile_wt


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
            tok_fn = _hr_attr(
                "_get_gofile_token",
                _get_gofile_token,
                _ORIG_GET_GOFILE_TOKEN,
                "aether_dl.resolvers.filehosters",
            )
            wt_fn = _hr_attr(
                "_get_gofile_wt",
                _get_gofile_wt,
                _ORIG_GET_GOFILE_WT,
                "aether_dl.resolvers.filehosters",
            )
            token, tok_err = tok_fn(client, proxy_url=proxy_url)
            if not token:
                return [_make_error_item(url, "GoFile", tok_err or "Could not acquire GoFile guest token", can_open_browser=True)]
            wt = wt_fn(client)

            def _fetch_contents(cid: str, tok: str) -> tuple[dict[str, Any] | None, int]:
                r = client.get(
                    f"https://api.gofile.io/contents/{cid}",
                    params={"wt": wt},
                    headers={"Authorization": f"Bearer {tok}"},
                )
                js = _safe_json(r)
                return (js if isinstance(js, dict) else None), r.status_code

            res_json, res_status = _fetch_contents(content_id, token)
            # If cached token or website token (wt) was rejected, refresh both once automatically
            res_stat_str = str(res_json.get("status") or "") if isinstance(res_json, dict) else ""
            if (
                res_stat_str in ("error-notAuth", "error-auth", "error-token", "error-wt", "error-badRequest")
                or res_status in (401, 403)
                or (not isinstance(res_json, dict) and res_status >= 400)
            ):
                token, tok_err = tok_fn(client, force_refresh=True, proxy_url=proxy_url)
                if callable_accepts_kwarg(wt_fn, "force_refresh"):
                    wt = wt_fn(client, force_refresh=True)
                else:
                    wt = wt_fn(client)
                if token:
                    res_json, res_status = _fetch_contents(content_id, token)
            if not isinstance(res_json, dict):
                return [_make_error_item(url, "GoFile", f"GoFile contents returned non-JSON HTTP {res_status}", can_open_browser=True)]

            root_data = res_json.get("data") if isinstance(res_json.get("data"), dict) else {}
            pw_stat = str(root_data.get("passwordStatus") or "").lower()
            if root_data.get("password") and pw_stat in ("passwordrequired", "passwordwrong"):
                return [_make_error_item(url, "GoFile", "GoFile folder is password-protected — click 'Verify in App' to unlock and download.", can_open_browser=True)]

            root_pkg = sanitize_filename(str(root_data.get("name") or "GoFile"), "GoFile")
            items = parse_gofile_response(res_json, token, clean_page_url, force_fragment=bool(wanted_child))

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
                    return [
                        _make_error_item(
                            url,
                            "GoFile",
                            f"GoFile item #{wanted_child} was not found in this folder.",
                            can_open_browser=True,
                        )
                    ]
                return items
            status = res_json.get("status", "unknown")
            return [_make_error_item(url, "GoFile", f"GoFile returned status: {status}", can_open_browser=True)]
    except LoopbackRedirectBlocked:
        return [
            _make_error_item(
                url,
                "GoFile",
                "Blocked: the remote link redirects to a local (loopback) or internal network address.",
                can_open_browser=False,
            )
        ]
    except Exception as exc:
        _maybe_reraise_transport_error(exc)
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
            except LoopbackRedirectBlocked:
                return [
                    _make_error_item(
                        url,
                        "Pixeldrain",
                        "Blocked: the remote link redirects to a local (loopback) or internal network address.",
                        can_open_browser=False,
                    )
                ]
            except Exception as exc:
                _maybe_reraise_transport_error(exc, raise_on_cooldown=raise_on_cooldown)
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
            except LoopbackRedirectBlocked:
                return [
                    _make_error_item(
                        url,
                        "Pixeldrain",
                        "Blocked: the remote link redirects to a local (loopback) or internal network address.",
                        can_open_browser=False,
                    )
                ]
            except Exception as exc:
                _maybe_reraise_transport_error(exc, raise_on_cooldown=raise_on_cooldown)
                return [_make_error_item(url, "Pixeldrain", f"Pixeldrain list error: {_redact_proxy_error(str(exc), proxy_url)}")]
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

            dl_hdrs = {
                "User-Agent": USER_AGENT,
                "Referer": eff_url,
                "HX-Request": "true",
                "HX-Current-URL": eff_url,
            }
            direct: str | None = None
            direct_stream_info: dict[str, Any] | None = None
            with client.stream(
                "GET",
                dl_endpoint,
                follow_redirects=False,
                headers=dl_hdrs,
            ) as dl_r:
                direct = dl_r.headers.get("hx-redirect") or dl_r.headers.get("location")
                if not direct and 200 <= dl_r.status_code < 300:
                    probe_direct = extract_probe_info(dl_r)
                    if not probe_direct["is_html"] and (
                        probe_direct["is_attachment"]
                        or (probe_direct["content_type"] and not probe_direct["content_type"].startswith("text/"))
                    ):
                        direct_stream_info = probe_direct
            if direct_stream_info is not None:
                extra_s = {"Referer": eff_url}
                ck_s = _scoped_cookie_header(
                    client,
                    direct_stream_info["resolved_url"],
                    eff_url,
                    eff_parsed.hostname or "buzzheavier.com",
                    "buzzheavier.com",
                )
                if ck_s:
                    extra_s["Cookie"] = ck_s
                return [
                    _make_direct_item(
                        url=url,
                        resolved_url=direct_stream_info["resolved_url"],
                        filename=direct_stream_info["filename"] or fallback_name or f"{fid}.bin",
                        package_name="Buzzheavier",
                        size_bytes=int(direct_stream_info["content_length"] or 0),
                        supports_range=bool(direct_stream_info["supports_range"]),
                        content_type=direct_stream_info["content_type"],
                        extra_headers=extra_s,
                    )
                ]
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
    except LoopbackRedirectBlocked:
        return [
            _make_error_item(
                url,
                "Buzzheavier",
                "Blocked: the remote link redirects to a local (loopback) or internal network address.",
                can_open_browser=False,
            )
        ]
    except Exception as exc:
        _maybe_reraise_transport_error(exc, raise_on_cooldown=raise_on_cooldown)
        return [_make_error_item(url, "Buzzheavier", f"Buzzheavier error: {_redact_proxy_error(str(exc), proxy_url)}", can_open_browser=True)]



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
            except LoopbackRedirectBlocked:
                return [
                    _make_error_item(
                        url,
                        "Krakenfiles",
                        "Blocked: the remote link redirects to a local (loopback) or internal network address.",
                        can_open_browser=False,
                    )
                ]
            except Exception as exc:
                _maybe_reraise_transport_error(exc, raise_on_cooldown=raise_on_cooldown)
                return [_make_error_item(url, "Krakenfiles", f"Krakenfiles probe failed: {_redact_proxy_error(str(exc), proxy_url)}", can_open_browser=True)]
    except HostCooldownDetected:
        raise
    except LoopbackRedirectBlocked:
        return [
            _make_error_item(
                url,
                "Krakenfiles",
                "Blocked: the remote link redirects to a local (loopback) or internal network address.",
                can_open_browser=False,
            )
        ]
    except Exception as exc:
        _maybe_reraise_transport_error(exc, raise_on_cooldown=raise_on_cooldown)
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
    except LoopbackRedirectBlocked:
        return [
            _make_error_item(
                url,
                "Workupload",
                "Blocked: the remote link redirects to a local (loopback) or internal network address.",
                can_open_browser=False,
            )
        ]
    except Exception as exc:
        _maybe_reraise_transport_error(exc, raise_on_cooldown=raise_on_cooldown)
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
    except LoopbackRedirectBlocked:
        return [
            _make_error_item(
                url,
                "FuckingFast",
                "Blocked: the remote link redirects to a local (loopback) or internal network address.",
                can_open_browser=False,
            )
        ]
    except Exception as exc:
        _maybe_reraise_transport_error(exc)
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
    except LoopbackRedirectBlocked:
        return [
            _make_error_item(
                url,
                "1Fichier",
                "Blocked: the remote link redirects to a local (loopback) or internal network address.",
                can_open_browser=False,
            )
        ]
    except Exception as exc:
        _maybe_reraise_transport_error(exc, raise_on_cooldown=raise_on_cooldown)
        return [_make_error_item(url, "1Fichier", f"1Fichier error: {_redact_proxy_error(str(exc), proxy_url)}")]



def parse_qiwigg_html(html_text: str, page_url: str) -> tuple[str | None, str]:
    """Extract direct CDN download URL and filename from a Qiwi.gg HTML page."""
    soup = BeautifulSoup(html_text, "lxml")
    title_el = soup.select_one("h1, .page_TextHeading__file, title")
    fname = sanitize_filename(title_el.get_text(strip=True)) if title_el else ""
    for sel in ("a#DownloadButton", "a[href*='spyderrock.com']", "a[href*='qiwi.lol']", "a[download]"):
        el = soup.select_one(sel)
        if el and el.get("href"):
            return urljoin(page_url, str(el["href"]).strip()), fname
    m = re.search(r"""https?://(?:[a-z0-9-]+\.)*(?:spyderrock\.com|qiwi\.lol)/[^\s"'<>]+""", html_text, re.IGNORECASE)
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
    except LoopbackRedirectBlocked:
        return [
            _make_error_item(
                url,
                "Qiwi.gg",
                "Blocked: the remote link redirects to a local (loopback) or internal network address.",
                can_open_browser=False,
            )
        ]
    except Exception as exc:
        _maybe_reraise_transport_error(exc)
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
            form = soup.find("form", {"name": "F1"})
            if form is None:
                for cand_form in soup.find_all("form"):
                    if cand_form.find("input", {"name": "op"}) or cand_form.find("input", {"name": "id"}):
                        form = cand_form
                        break
            if form:
                data: dict[str, str] = {}
                for inp in form.find_all("input"):
                    name = inp.get("name")
                    if name:
                        data[str(name)] = str(inp.get("value") or "")
                action = urljoin(page_eff_url, str(form.get("action") or ""))
                loc = ""
                post_html = ""
                ct_post = ""
                with client.stream(
                    "POST",
                    action,
                    data=data,
                    follow_redirects=False,
                    headers={"User-Agent": USER_AGENT, "Referer": page_eff_url},
                ) as post_r:
                    loc = str(post_r.headers.get("location") or "")
                    if not loc:
                        ct_post = str(post_r.headers.get("content-type") or "").lower()
                        if "html" in ct_post or "text/" in ct_post or "json" in ct_post or not ct_post:
                            post_html = _read_bounded_text(post_r, max_bytes=524288)
                if not loc and post_html:
                    stripped_post = post_html.lstrip()
                    if "json" in ct_post or stripped_post.startswith("{"):
                        try:
                            j_payload = json.loads(post_html)
                            if isinstance(j_payload, dict):
                                raw_j_url = j_payload.get("url") or (
                                    (j_payload.get("data") or {}).get("url")
                                    if isinstance(j_payload.get("data"), dict)
                                    else None
                                )
                                if isinstance(raw_j_url, str) and raw_j_url.strip():
                                    loc = raw_j_url.strip()
                        except Exception:
                            pass
                    if not loc:
                        post_soup = BeautifulSoup(post_html, "lxml")
                        for a_tag in post_soup.find_all("a", href=True):
                            href_s = str(a_tag.get("href") or "").strip()
                            if not href_s:
                                continue
                            abs_href = urljoin(page_eff_url, href_s)
                            href_path = urlparse(abs_href).path or ""
                            if "/d/" in href_path or "/cgi-bin/dl.cgi" in href_path:
                                loc = abs_href
                                break
                        if not loc:
                            m_dl = re.search(
                                r"""https?://[^\s"'<>]+(?:/d/|/cgi-bin/dl\.cgi)[^\s"'<>]*""",
                                post_html,
                                re.IGNORECASE,
                            )
                            if m_dl:
                                loc = html_lib.unescape(m_dl.group(0))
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
    except LoopbackRedirectBlocked:
        return [
            _make_error_item(
                url,
                label,
                "Blocked: the remote link redirects to a local (loopback) or internal network address.",
                can_open_browser=False,
            )
        ]
    except Exception as exc:
        _maybe_reraise_transport_error(exc, raise_on_cooldown=raise_on_cooldown)
        return [_make_error_item(url, label, f"{label} error: {_redact_proxy_error(str(exc), proxy_url)}", can_open_browser=True)]

