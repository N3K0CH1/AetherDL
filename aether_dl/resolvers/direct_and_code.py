# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Code forge, open-archive & gallery resolvers (GitHub, GitLab, Codeberg, SourceForge, Archive.org, Modrinth, Filebin, Bunkr, CyberDrop)."""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import contextvars
import html as html_lib
import http.cookiejar
import json
import re
import threading
import time
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlencode, urljoin, urlparse, urlunparse

import httpx
from bs4 import BeautifulSoup

from ..models import GrabbedItem
from ..net_utils import (
    USER_AGENT,
    detect_captcha_or_challenge,
    extract_probe_info,
    filename_from_url,
    infer_category,
    normalize_proxy_url as _normalize_proxy_url,
    redact_proxy_error as _redact_proxy_error,
    sanitize_filename,
)
from ..quotas import host_key_from_url
from .common import (
    HostCooldownDetected,
    _browser_headers,
    _call_make_resolver_client as _make_resolver_client,
    _call_probe_http,
    _check_html_cooldown,
    _clone_cookies,
    _export_client_cookies,
    _fetch_html_or_direct,
    _finalize_probed_headers,
    _hr_attr,
    _is_viking_mirror,
    _looks_like_nextcloud_url,
    _make_direct_item,
    _make_error_item,
    _read_bounded_text,
    _resolve_generic_direct as _orig_resolve_generic_direct,
    _safe_json,
    _same_site_for_cookies,
    _scoped_cookie_header,
    parse_host_cooldown_seconds,
)


def _resolve_generic_direct(*args: Any, **kwargs: Any) -> list[GrabbedItem]:
    fn = _hr_attr(
        "_resolve_generic_direct",
        _orig_resolve_generic_direct,
        _orig_resolve_generic_direct,
        "aether_dl.resolvers.common",
    )
    return fn(*args, **kwargs)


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

