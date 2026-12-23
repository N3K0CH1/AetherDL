# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Cloud-storage share resolvers (Google Drive, Yandex Disk, pCloud, SwissTransfer, Box, Mail.ru, VikingFile, Nextcloud)."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import parse_qs, urlencode, urljoin, urlparse, urlunparse

import httpx
from bs4 import BeautifulSoup

from ..models import GrabbedItem
from ..net_utils import (
    USER_AGENT,
    detect_captcha_or_challenge,
    extract_probe_info,
    filename_from_url,
    is_internal_url,
    redact_proxy_error as _redact_proxy_error,
    sanitize_filename,
)
from ..quotas import host_key_from_url
from .common import (
    HostCooldownDetected,
    LoopbackRedirectBlocked,
    _browser_headers,
    _call_make_resolver_client as _make_resolver_client,
    _call_probe_http,
    _check_html_cooldown,
    _fetch_html_or_direct,
    _finalize_probed_headers,
    _make_direct_item,
    _make_error_item,
    _maybe_reraise_transport_error,
    _read_bounded_text,
    _safe_json,
    _scoped_cookie_header,
)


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
    if not file_id or not re.fullmatch(r"[a-zA-Z0-9_-]+", file_id):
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
    except LoopbackRedirectBlocked:
        return [
            _make_error_item(
                url,
                "Google Drive",
                "Blocked: the remote link redirects to a local (loopback) or internal network address.",
                can_open_browser=False,
            )
        ]
    except Exception as exc:
        _maybe_reraise_transport_error(exc)
        return [_make_error_item(url, "Google Drive", f"Google Drive probe failed: {_redact_proxy_error(str(exc), proxy_url)}", can_open_browser=True)]

    return [
        _make_error_item(
            url,
            "Google Drive",
            "Google Drive returned a webpage instead of a downloadable file — click 'Verify in App' to download.",
            can_open_browser=True,
        )
    ]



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
    except LoopbackRedirectBlocked:
        return [
            _make_error_item(
                url,
                "Yandex Disk",
                "Blocked: the remote link redirects to a local (loopback) or internal network address.",
                can_open_browser=False,
            )
        ]
    except Exception as exc:
        _maybe_reraise_transport_error(exc)
        return [_make_error_item(url, "Yandex Disk", f"Yandex Disk error: {_redact_proxy_error(str(exc), proxy_url)}")]
    return [_make_error_item(url, "Yandex Disk", "Could not locate downloadable Yandex Disk file")]


_SAFE_API_HOST_RE = re.compile(r"^[A-Za-z0-9.-]+(?::\d+)?$")


def _is_valid_remote_api_host(raw_host: str) -> bool:
    """Validate an API-supplied hostname[:port] and reject loopback/internal SSRF targets."""
    h = str(raw_host or "").strip()
    if not h or not _SAFE_API_HOST_RE.match(h):
        return False
    host_only = h.split(":", 1)[0].strip().lower()
    if not host_only or ".." in host_only or host_only.startswith(".") or host_only.endswith("."):
        return False
    return not is_internal_url(f"https://{h}/")


def parse_pcloud_json(payload: dict[str, Any], url: str, fallback_name: str = "") -> list[GrabbedItem]:
    """Parse pCloud getpublinkdownload JSON response into a direct GrabbedItem."""
    if payload.get("result") != 0:
        err = str(payload.get("error") or f"pCloud API error {payload.get('result')}")
        return [_make_error_item(url, "pCloud", err)]
    hosts = payload.get("hosts") or []
    path = str(payload.get("path") or "")
    if not hosts or not path or not path.startswith("/"):
        return []
    host0 = str(hosts[0] or "").strip()
    if not _is_valid_remote_api_host(host0):
        return []
    direct = f"https://{host0}{path}"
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
                except LoopbackRedirectBlocked:
                    return [
                        _make_error_item(
                            url,
                            "pCloud",
                            "Blocked: the remote link redirects to a local (loopback) or internal network address.",
                            can_open_browser=False,
                        )
                    ]
                except Exception as exc:
                    _maybe_reraise_transport_error(exc)
                return items
            return items or [_make_error_item(url, "pCloud", "pCloud returned no files", can_open_browser=True)]
    except LoopbackRedirectBlocked:
        return [
            _make_error_item(
                url,
                "pCloud",
                "Blocked: the remote link redirects to a local (loopback) or internal network address.",
                can_open_browser=False,
            )
        ]
    except Exception as exc:
        _maybe_reraise_transport_error(exc)
        return [_make_error_item(url, "pCloud", f"pCloud error: {_redact_proxy_error(str(exc), proxy_url)}", can_open_browser=True)]


def parse_swisstransfer_json(payload: dict[str, Any], link_uuid: str, url: str) -> list[GrabbedItem]:
    """Parse SwissTransfer /api/links/{uuid} metadata payload."""
    data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
    container = data.get("container") or {}
    download_host = str(data.get("downloadHost") or "download.swisstransfer.com").strip()
    if not _is_valid_remote_api_host(download_host):
        return []
    files = container.get("files") or []
    pkg = sanitize_filename(str(container.get("message") or f"SwissTransfer ({link_uuid[:8]})"))
    items: list[GrabbedItem] = []
    for f in files:
        fid = str(f.get("UUID") or f.get("uuid") or "").strip()
        fname = sanitize_filename(str(f.get("fileName") or "file"))
        if not fid or "/" in fid or "\\" in fid or ".." in fid:
            continue
        dl_path = f"/api/download/{link_uuid}/{fid}"
        if not dl_path.startswith("/"):
            continue
        dl_url = f"https://{download_host}{dl_path}"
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
    except LoopbackRedirectBlocked:
        return [
            _make_error_item(
                url,
                "SwissTransfer",
                "Blocked: the remote link redirects to a local (loopback) or internal network address.",
                can_open_browser=False,
            )
        ]
    except Exception as exc:
        _maybe_reraise_transport_error(exc)
        return [_make_error_item(url, "SwissTransfer", f"SwissTransfer error: {_redact_proxy_error(str(exc), proxy_url)}", can_open_browser=True)]
    return [_make_error_item(url, "SwissTransfer", "No downloadable files found in SwissTransfer link", can_open_browser=True)]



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
    except LoopbackRedirectBlocked:
        return [
            _make_error_item(
                url,
                host,
                "Blocked: the remote link redirects to a local (loopback) or internal network address.",
                can_open_browser=False,
            )
        ]
    except Exception as exc:
        _maybe_reraise_transport_error(exc, raise_on_cooldown=raise_on_cooldown)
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
    except LoopbackRedirectBlocked:
        return [
            _make_error_item(
                url,
                "Nextcloud",
                "Blocked: the remote link redirects to a local (loopback) or internal network address.",
                can_open_browser=False,
            )
        ]
    except Exception as exc:
        _maybe_reraise_transport_error(exc)
    return []

