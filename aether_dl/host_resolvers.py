"""Dedicated file-hosting resolvers for MediaFire, Google Drive, GoFile, Pixeldrain, Archive.org, Krakenfiles, Workupload, FuckingFast, 1Fichier, Filebin/Catbox/0x0.st, GitHub/GitLab/Codeberg, SourceForge, Buzzheavier, Bunkr/CyberDrop, Dropbox, HuggingFace, OneDrive, and honest Mega.nz detection."""

from __future__ import annotations

import base64
import re
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, urlencode, urljoin, urlparse, urlunparse

import httpx
from bs4 import BeautifulSoup

from .models import GrabbedItem
from .net_utils import (
    USER_AGENT,
    detect_captcha_or_challenge,
    extract_probe_info,
    filename_from_url,
    infer_category,
    probe_http,
    sanitize_filename,
)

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
)


def is_file_host(url: str) -> bool:
    """Return True when the URL belongs to a known dedicated file host."""
    host = (urlparse(url).hostname or "").lower()
    return any(host == dom or host.endswith(f".{dom}") for dom in FILE_HOST_DOMAINS)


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
        status="ready",
    )


def _make_error_item(url: str, package_name: str, message: str) -> GrabbedItem:
    return GrabbedItem(
        url=url,
        resolved_url=url,
        filename=filename_from_url(url),
        package_name=package_name,
        engine="http",
        category="other",
        selected=False,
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


def _resolve_mediafire_file(url: str, client: httpx.Client) -> GrabbedItem:
    resp = client.get(url, headers=_browser_headers("https://www.mediafire.com/"))
    gate = detect_captcha_or_challenge(resp.text, resp.status_code)
    if gate:
        return _make_error_item(url, "MediaFire", gate)
    if resp.status_code >= 400:
        return _make_error_item(url, "MediaFire", f"MediaFire returned HTTP {resp.status_code}")

    direct = parse_mediafire_html(resp.text, str(resp.url))
    if not direct:
        return _make_error_item(url, "MediaFire", "Could not locate MediaFire download button on page")

    extra = {"Referer": "https://www.mediafire.com/"}
    try:
        info = probe_http(direct, extra_headers=extra)
        if not info["is_html"] and info["status_code"] < 400:
            return _make_direct_item(
                url=url,
                resolved_url=info["resolved_url"],
                filename=info["filename"],
                package_name="MediaFire",
                size_bytes=int(info["content_length"] or 0),
                supports_range=bool(info["supports_range"]),
                content_type=info["content_type"],
                extra_headers=extra,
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


def _resolve_mediafire(url: str) -> list[GrabbedItem]:
    parsed = urlparse(url)
    path = parsed.path

    with httpx.Client(follow_redirects=True, timeout=httpx.Timeout(15.0, connect=8.0)) as client:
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
                data = r.json().get("response", {})
                files = (data.get("folder_content") or {}).get("files") or []
                if files:
                    items: list[GrabbedItem] = []
                    for f in files[:30]:
                        qkey = f.get("quickkey")
                        fname = sanitize_filename(f.get("filename") or "mediafire_file")
                        fsize = int(f.get("size") or 0)
                        if not qkey:
                            continue
                        file_page = f"https://www.mediafire.com/file/{qkey}/{fname}/file"
                        # Resolve up to 10 items eagerly; remaining items refresh cleanly on download start
                        if len(items) < 10:
                            resolved_item = _resolve_mediafire_file(file_page, client)
                            if resolved_item.size_bytes == 0 and fsize > 0:
                                resolved_item.size_bytes = fsize
                            resolved_item.package_name = f"MediaFire ({folder_key})"
                            items.append(resolved_item)
                        else:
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
            except Exception as exc:
                return [_make_error_item(url, "MediaFire", f"MediaFire folder error: {exc}")]

        return [_resolve_mediafire_file(url, client)]


# ---------------- Google Drive ----------------

def parse_gdrive_confirm_html(html_text: str, page_url: str) -> str | None:
    """Parse Google Drive's large-file virus-scan warning form to get the confirmed URL."""
    soup = BeautifulSoup(html_text, "lxml")
    form = soup.find("form", {"id": "download-form"})
    if not form:
        return None
    action = form.get("action") or page_url
    params: dict[str, str] = {}
    for inp in form.find_all("input"):
        name = inp.get("name")
        val = inp.get("value")
        if name and val is not None:
            params[str(name)] = str(val)
    if not params:
        return None
    sep = "&" if "?" in str(action) else "?"
    return f"{action}{sep}{urlencode(params)}"


def _resolve_gdrive(url: str) -> list[GrabbedItem]:
    parsed = urlparse(url)
    path = parsed.path
    if "/folders/" in path:
        return [_make_error_item(url, "Google Drive", "Google Drive folder links require browser download or individual file URLs.")]

    file_m = re.search(r"/file/d/([a-zA-Z0-9_-]+)", path)
    qs = parse_qs(parsed.query)
    file_id = file_m.group(1) if file_m else (qs.get("id", [None])[0])
    if not file_id:
        return []

    direct = f"https://drive.usercontent.google.com/download?id={file_id}&export=download&confirm=t"
    try:
        with httpx.Client(follow_redirects=True, timeout=httpx.Timeout(15.0, connect=8.0), headers={"User-Agent": USER_AGENT}) as client:
            with client.stream("GET", direct) as resp:
                info = extract_probe_info(resp)
                if not info["is_html"] and resp.status_code < 400:
                    return [
                        _make_direct_item(
                            url=url,
                            resolved_url=info["resolved_url"],
                            filename=info["filename"],
                            package_name="Google Drive",
                            size_bytes=int(info["content_length"] or 0),
                            supports_range=bool(info["supports_range"]),
                            content_type=info["content_type"],
                        )
                    ]
                html_text = resp.read().decode("utf-8", errors="ignore")

            confirmed = parse_gdrive_confirm_html(html_text, direct)
            if confirmed:
                c_info = probe_http(confirmed)
                if not c_info["is_html"]:
                    return [
                        _make_direct_item(
                            url=url,
                            resolved_url=c_info["resolved_url"],
                            filename=c_info["filename"],
                            package_name="Google Drive",
                            size_bytes=int(c_info["content_length"] or 0),
                            supports_range=bool(c_info["supports_range"]),
                            content_type=c_info["content_type"],
                        )
                    ]
            gate = detect_captcha_or_challenge(html_text)
            if gate:
                return [_make_error_item(url, "Google Drive", gate)]
    except Exception as exc:
        return [_make_error_item(url, "Google Drive", f"Google Drive probe failed: {exc}")]

    return [
        _make_direct_item(
            url=url,
            resolved_url=direct,
            filename=f"gdrive_{file_id}",
            package_name="Google Drive",
        )
    ]


# ---------------- GoFile ----------------

def parse_gofile_response(data: dict[str, Any], token: str, page_url: str) -> list[GrabbedItem]:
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
        items.append(
            _make_direct_item(
                url=page_url,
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


def _resolve_gofile(url: str) -> list[GrabbedItem]:
    parsed = urlparse(url)
    m = re.match(r"^/d/([a-zA-Z0-9_-]+)", parsed.path)
    if not m:
        return []
    content_id = m.group(1)

    try:
        with httpx.Client(follow_redirects=True, timeout=httpx.Timeout(15.0, connect=8.0), headers={"User-Agent": USER_AGENT}) as client:
            acc = client.post("https://api.gofile.io/accounts")
            token = ((acc.json().get("data") or {}).get("token")) or ""
            if not token:
                return [_make_error_item(url, "GoFile", "Could not acquire GoFile guest token")]
            wt = "4fd6sg89d7s6"
            res = client.get(
                f"https://api.gofile.io/contents/{content_id}",
                params={"wt": wt},
                headers={"Authorization": f"Bearer {token}"},
            )
            items = parse_gofile_response(res.json(), token, url)
            if items:
                return items
            status = res.json().get("status", "unknown")
            return [_make_error_item(url, "GoFile", f"GoFile returned status: {status}")]
    except Exception as exc:
        return [_make_error_item(url, "GoFile", f"GoFile error: {exc}")]


# ---------------- Pixeldrain ----------------

def _resolve_pixeldrain(url: str) -> list[GrabbedItem]:
    parsed = urlparse(url)
    with httpx.Client(follow_redirects=True, timeout=httpx.Timeout(12.0, connect=8.0), headers={"User-Agent": USER_AGENT}) as client:
        file_m = re.match(r"^/u/([a-zA-Z0-9_-]+)", parsed.path)
        if file_m:
            fid = file_m.group(1)
            direct = f"https://pixeldrain.com/api/file/{fid}?download"
            try:
                info = client.get(f"https://pixeldrain.com/api/file/{fid}/info").json()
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
            except Exception:
                pass
            return [_make_direct_item(url=url, resolved_url=direct, filename=f"{fid}.bin", package_name="Pixeldrain", supports_range=True)]

        list_m = re.match(r"^/l/([a-zA-Z0-9_-]+)", parsed.path)
        if list_m:
            lid = list_m.group(1)
            try:
                data = client.get(f"https://pixeldrain.com/api/list/{lid}").json()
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
                return [_make_error_item(url, "Pixeldrain", f"Pixeldrain list error: {exc}")]
    return []


# ---------------- GitHub Releases ----------------

def _resolve_github(url: str) -> list[GrabbedItem]:
    parsed = urlparse(url)
    parts = [p for p in parsed.path.split("/") if p]
    # GitHub blob -> raw.githubusercontent.com
    if len(parts) >= 5 and parts[2] == "blob":
        owner, repo, _, ref = parts[:4]
        rest = "/".join(parts[4:])
        raw_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{ref}/{rest}"
        try:
            info = probe_http(raw_url)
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
            fname = filename_from_url(raw_url)
            return [_make_direct_item(url=url, resolved_url=raw_url, filename=fname, package_name=f"{owner}/{repo}")]

    # GitHub Releases page -> GitHub REST API assets
    if len(parts) >= 3 and parts[2] == "releases":
        owner, repo = parts[0], parts[1]
        if len(parts) >= 5 and parts[3] == "tag":
            api_url = f"https://api.github.com/repos/{owner}/{repo}/releases/tags/{parts[4]}"
        else:
            api_url = f"https://api.github.com/repos/{owner}/{repo}/releases/latest"
        try:
            with httpx.Client(timeout=12.0, headers={"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"}) as client:
                r = client.get(api_url)
                if r.status_code == 200:
                    rel = r.json()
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

def _resolve_sourceforge(url: str) -> list[GrabbedItem]:
    if "/files/" not in url and not url.endswith("/download"):
        return []
    try:
        # SourceForge serves the mirror binary immediately when User-Agent is curl
        info = probe_http(url, user_agent="curl/8.5.0")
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


def _resolve_buzzheavier(url: str) -> list[GrabbedItem]:
    parsed = urlparse(url)
    fid = parsed.path.strip("/").split("/")[0]
    if not fid:
        return []
    dl_endpoint = f"https://buzzheavier.com/{fid}/download"
    try:
        with httpx.Client(follow_redirects=False, timeout=12.0, headers={"User-Agent": USER_AGENT, "Referer": url, "HX-Request": "true"}) as client:
            r = client.get(dl_endpoint)
            direct = r.headers.get("hx-redirect") or r.headers.get("location")
            if direct:
                if direct.startswith("/"):
                    direct = f"https://buzzheavier.com{direct}"
                info = probe_http(direct, extra_headers={"Referer": url})
                return [
                    _make_direct_item(
                        url=url,
                        resolved_url=info["resolved_url"],
                        filename=info["filename"],
                        package_name="Buzzheavier",
                        size_bytes=int(info["content_length"] or 0),
                        supports_range=bool(info["supports_range"]),
                        content_type=info["content_type"],
                        extra_headers={"Referer": url},
                    )
                ]
    except Exception:
        pass
    return []


def _resolve_generic_direct(url: str, pkg_label: str) -> list[GrabbedItem]:
    try:
        info = probe_http(url)
        if not info["is_html"] and info["status_code"] < 400:
            return [
                _make_direct_item(
                    url=url,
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
        fname = sanitize_filename(Path(name).name)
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


def _resolve_archive_org(url: str) -> list[GrabbedItem]:
    parsed = urlparse(url)
    m = re.match(r"^/details/([^/?#]+)", parsed.path)
    if not m:
        return []
    identifier = m.group(1)
    try:
        with httpx.Client(follow_redirects=True, timeout=15.0, headers={"User-Agent": USER_AGENT}) as client:
            r = client.get(f"https://archive.org/metadata/{identifier}")
            if r.status_code == 200:
                items = parse_archive_org_metadata(identifier, r.json(), url)
                if items:
                    return items
    except Exception as exc:
        return [_make_error_item(url, "Archive.org", f"Archive.org metadata error: {exc}")]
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


def _resolve_krakenfiles(url: str) -> list[GrabbedItem]:
    try:
        with httpx.Client(follow_redirects=True, timeout=15.0, headers=_browser_headers(url)) as client:
            resp = client.get(url)
            gate = detect_captcha_or_challenge(resp.text, resp.status_code)
            if gate:
                return [_make_error_item(url, "Krakenfiles", gate)]
            action, token, fname = parse_krakenfiles_html(resp.text, str(resp.url))
            if not action or not token:
                return [_make_error_item(url, "Krakenfiles", "Could not find Krakenfiles download token")]
            post_r = client.post(
                action,
                data={"token": token},
                headers={"User-Agent": USER_AGENT, "Referer": str(resp.url), "X-Requested-With": "XMLHttpRequest"},
            )
            data = post_r.json()
            direct = str(data.get("url") or "").strip()
            if not direct:
                return [_make_error_item(url, "Krakenfiles", f"Krakenfiles returned: {data.get('status', 'no url')}")]
            extra = {"Referer": str(resp.url)}
            try:
                info = probe_http(direct, extra_headers=extra)
                return [
                    _make_direct_item(
                        url=url,
                        resolved_url=info["resolved_url"],
                        filename=info["filename"] or fname or "krakenfiles_download",
                        package_name="Krakenfiles",
                        size_bytes=int(info["content_length"] or 0),
                        supports_range=bool(info["supports_range"]),
                        content_type=info["content_type"],
                        extra_headers=extra,
                    )
                ]
            except Exception:
                return [
                    _make_direct_item(
                        url=url,
                        resolved_url=direct,
                        filename=fname or filename_from_url(direct),
                        package_name="Krakenfiles",
                        extra_headers=extra,
                    )
                ]
    except Exception as exc:
        return [_make_error_item(url, "Krakenfiles", f"Krakenfiles error: {exc}")]


# ---------------- Workupload ----------------

def _resolve_workupload(url: str) -> list[GrabbedItem]:
    m = re.match(r"^/(?:file|start)/([a-zA-Z0-9]+)", urlparse(url).path)
    if not m:
        return []
    fid = m.group(1)
    try:
        with httpx.Client(follow_redirects=True, timeout=15.0, headers=_browser_headers(url)) as client:
            start_r = client.get(f"https://workupload.com/start/{fid}")
            gate = detect_captcha_or_challenge(start_r.text, start_r.status_code)
            if gate:
                return [_make_error_item(url, "Workupload", gate)]
            api_r = client.get(
                f"https://workupload.com/api/file/getDownloadServer/{fid}",
                headers={"Referer": str(start_r.url), "X-Requested-With": "XMLHttpRequest"},
            )
            payload = api_r.json()
            direct = str(((payload.get("data") or {}).get("url")) or "").strip()
            if not direct:
                return [_make_error_item(url, "Workupload", "Workupload did not return a download server URL")]
            cookie_str = "; ".join(f"{k}={v}" for k, v in client.cookies.items())
            extra = {"Referer": str(start_r.url)}
            if cookie_str:
                extra["Cookie"] = cookie_str
            info = probe_http(direct, extra_headers=extra)
            return [
                _make_direct_item(
                    url=url,
                    resolved_url=info["resolved_url"],
                    filename=info["filename"],
                    package_name="Workupload",
                    size_bytes=int(info["content_length"] or 0),
                    supports_range=bool(info["supports_range"]),
                    content_type=info["content_type"],
                    extra_headers=extra,
                )
            ]
    except Exception as exc:
        return [_make_error_item(url, "Workupload", f"Workupload error: {exc}")]


# ---------------- FuckingFast ----------------

def parse_fuckingfast_html(html_text: str) -> str | None:
    """Extract the direct download URL embedded in FuckingFast's page JS."""
    m = re.search(r"""window\.open\(\s*["'](https?://fuckingfast\.co/dl/[^"']+)["']""", html_text)
    if m:
        return m.group(1)
    m2 = re.search(r"""["'](https?://fuckingfast\.co/dl/[^"'\s<>]+)["']""", html_text)
    return m2.group(1) if m2 else None


def _resolve_fuckingfast(url: str) -> list[GrabbedItem]:
    try:
        with httpx.Client(follow_redirects=True, timeout=15.0, headers=_browser_headers(url)) as client:
            r = client.get(url)
            gate = detect_captcha_or_challenge(r.text, r.status_code)
            if gate:
                return [_make_error_item(url, "FuckingFast", gate)]
            direct = parse_fuckingfast_html(r.text)
            if not direct:
                return [_make_error_item(url, "FuckingFast", "Could not locate FuckingFast direct link on page")]
            extra = {"Referer": str(r.url)}
            info = probe_http(direct, extra_headers=extra)
            return [
                _make_direct_item(
                    url=url,
                    resolved_url=info["resolved_url"],
                    filename=info["filename"],
                    package_name="FuckingFast",
                    size_bytes=int(info["content_length"] or 0),
                    supports_range=bool(info["supports_range"]),
                    content_type=info["content_type"],
                    extra_headers=extra,
                )
            ]
    except Exception as exc:
        return [_make_error_item(url, "FuckingFast", f"FuckingFast error: {exc}")]


# ---------------- 1Fichier ----------------

def parse_1fichier_html(html_text: str, page_url: str) -> tuple[str | None, str | None]:
    """Parse 1Fichier page; returns (direct_url, error_message)."""
    gate = detect_captcha_or_challenge(html_text)
    if gate:
        return None, gate
    soup = BeautifulSoup(html_text, "lxml")
    ok_btn = soup.select_one("a.ok.btn-general, a[href*='1fichier.com/c']")
    if ok_btn and ok_btn.get("href"):
        return str(ok_btn["href"]).strip(), None
    if "you must wait" in html_text.lower() or "please wait" in html_text.lower():
        return None, "1Fichier free download cooldown timer is active — retry later or wait in your browser."
    adz = soup.find("input", {"name": "adz"})
    if adz:
        return None, "1Fichier requires clicking through its browser download page."
    return None, "Could not locate direct 1Fichier download link."


def _resolve_1fichier(url: str) -> list[GrabbedItem]:
    try:
        with httpx.Client(follow_redirects=True, timeout=15.0, headers=_browser_headers(url)) as client:
            r = client.get(url)
            ctype = (r.headers.get("content-type") or "").lower()
            if "html" not in ctype and r.status_code < 400:
                info = extract_probe_info(r)
                return [
                    _make_direct_item(
                        url=url,
                        resolved_url=info["resolved_url"],
                        filename=info["filename"],
                        package_name="1Fichier",
                        size_bytes=int(info["content_length"] or 0),
                        supports_range=bool(info["supports_range"]),
                        content_type=info["content_type"],
                    )
                ]
            direct, err = parse_1fichier_html(r.text, str(r.url))
            if err or not direct:
                return [_make_error_item(url, "1Fichier", err or "1Fichier extraction failed")]
            info = probe_http(direct, extra_headers={"Referer": str(r.url)})
            return [
                _make_direct_item(
                    url=url,
                    resolved_url=info["resolved_url"],
                    filename=info["filename"],
                    package_name="1Fichier",
                    size_bytes=int(info["content_length"] or 0),
                    supports_range=bool(info["supports_range"]),
                    content_type=info["content_type"],
                    extra_headers={"Referer": str(r.url)},
                )
            ]
    except Exception as exc:
        return [_make_error_item(url, "1Fichier", f"1Fichier error: {exc}")]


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


def _resolve_filebin(url: str) -> list[GrabbedItem]:
    parts = [p for p in urlparse(url).path.split("/") if p]
    if not parts:
        return []
    if len(parts) >= 2:
        return _resolve_generic_direct(url, "Filebin")
    bin_id = parts[0]
    try:
        with httpx.Client(follow_redirects=True, timeout=12.0, headers={"User-Agent": USER_AGENT, "Accept": "application/json"}) as client:
            r = client.get(f"https://filebin.net/{bin_id}")
            if r.status_code == 200 and "json" in (r.headers.get("content-type") or "").lower():
                items = parse_filebin_response(r.json(), bin_id)
                if items:
                    return items
    except Exception:
        pass
    return []


def _resolve_gitlab_codeberg(url: str, host_label: str) -> list[GrabbedItem]:
    parsed = urlparse(url)
    if "/-/blob/" in parsed.path:
        direct = url.replace("/-/blob/", "/-/raw/", 1)
        return _resolve_generic_direct(direct, host_label) or [
            _make_direct_item(url=url, resolved_url=direct, filename=filename_from_url(direct), package_name=host_label)
        ]
    if "/src/branch/" in parsed.path:
        direct = url.replace("/src/branch/", "/raw/branch/", 1)
        return _resolve_generic_direct(direct, host_label) or [
            _make_direct_item(url=url, resolved_url=direct, filename=filename_from_url(direct), package_name=host_label)
        ]
    if "/blob/" in parsed.path:
        direct = url.replace("/blob/", "/raw/", 1)
        return _resolve_generic_direct(direct, host_label) or [
            _make_direct_item(url=url, resolved_url=direct, filename=filename_from_url(direct), package_name=host_label)
        ]
    return []


def _resolve_bunkr_cyberdrop(url: str, host_label: str) -> list[GrabbedItem]:
    try:
        with httpx.Client(follow_redirects=True, timeout=15.0, headers=_browser_headers(url)) as client:
            r = client.get(url)
            gate = detect_captcha_or_challenge(r.text, r.status_code)
            if gate:
                return [_make_error_item(url, host_label, gate)]
            soup = BeautifulSoup(r.text, "lxml")
            media_links: list[str] = []
            seen: set[str] = set()
            for sel, attr in (
                ("a#download-btn", "href"),
                ("a.ic-download-01", "href"),
                ("video source", "src"),
                ("img.max-h-full", "src"),
                ("a[href*='/f/']", "href"),
            ):
                for el in soup.select(sel):
                    ref = str(el.get(attr) or "").strip()
                    if not ref or ref.startswith("#"):
                        continue
                    abs_u = urljoin(str(r.url), ref)
                    if abs_u not in seen and abs_u.startswith(("http://", "https://")):
                        seen.add(abs_u)
                        media_links.append(abs_u)
            if media_links:
                return [
                    _make_direct_item(
                        url=link,
                        resolved_url=link,
                        filename=filename_from_url(link),
                        package_name=host_label,
                        supports_range=True,
                        extra_headers={"Referer": str(r.url)},
                    )
                    for link in media_links[:50]
                ]
    except Exception:
        pass
    return []


def resolve_file_host(url: str) -> list[GrabbedItem] | None:
    """Resolve a known file-hosting URL into direct GrabbedItem(s), or None if not matched."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()

    if host in ("mega.nz", "mega.co.nz") or host.endswith(".mega.nz"):
        return [
            _make_error_item(
                url,
                "MEGA",
                "MEGA encrypts files client-side with a fragment key (#...). Use megacmd/megatools or download in your browser.",
            )
        ]
    if host == "mediafire.com" or host.endswith(".mediafire.com"):
        return _resolve_mediafire(url)
    if host in ("drive.google.com", "docs.google.com", "drive.usercontent.google.com"):
        return _resolve_gdrive(url)
    if host == "gofile.io" or host.endswith(".gofile.io"):
        return _resolve_gofile(url)
    if host in ("pixeldrain.com", "www.pixeldrain.com"):
        return _resolve_pixeldrain(url)
    if host == "archive.org" or host.endswith(".archive.org"):
        return _resolve_archive_org(url) or None
    if host == "krakenfiles.com" or host.endswith(".krakenfiles.com"):
        return _resolve_krakenfiles(url)
    if host == "workupload.com" or host.endswith(".workupload.com"):
        return _resolve_workupload(url)
    if host == "fuckingfast.co" or host.endswith(".fuckingfast.co"):
        return _resolve_fuckingfast(url)
    if host == "1fichier.com" or host.endswith(".1fichier.com"):
        return _resolve_1fichier(url)
    if host == "filebin.net" or host.endswith(".filebin.net"):
        return _resolve_filebin(url) or None
    if host in ("catbox.moe", "files.catbox.moe", "litterbox.catbox.moe", "0x0.st", "transfer.sh"):
        return _resolve_generic_direct(url, host) or None
    if host in ("github.com", "www.github.com"):
        res = _resolve_github(url)
        return res or None
    if host == "gitlab.com" or host.endswith(".gitlab.com"):
        return _resolve_gitlab_codeberg(url, "GitLab") or None
    if host == "codeberg.org":
        return _resolve_gitlab_codeberg(url, "Codeberg") or None
    if host == "sourceforge.net" or host.endswith(".sourceforge.net"):
        res = _resolve_sourceforge(url)
        return res or None
    if host == "buzzheavier.com" or host.endswith(".buzzheavier.com"):
        res = _resolve_buzzheavier(url)
        return res or None
    if "bunkr" in host or "cyberdrop" in host:
        label = "Bunkr" if "bunkr" in host else "CyberDrop"
        return _resolve_bunkr_cyberdrop(url, label) or None
    if host.endswith("dropbox.com") and ("/s/" in parsed.path or "/scl/fi/" in parsed.path):
        qs = parse_qs(parsed.query, keep_blank_values=True)
        qs["dl"] = ["1"]
        direct = urlunparse(parsed._replace(query=urlencode(qs, doseq=True)))
        return _resolve_generic_direct(direct, "Dropbox") or [
            _make_direct_item(url=url, resolved_url=direct, filename=filename_from_url(direct), package_name="Dropbox")
        ]
    if host == "huggingface.co" and "/blob/" in parsed.path:
        direct = url.replace("/blob/", "/resolve/", 1)
        return _resolve_generic_direct(direct, "HuggingFace") or [
            _make_direct_item(url=url, resolved_url=direct, filename=filename_from_url(direct), package_name="HuggingFace")
        ]
    if host in ("onedrive.live.com", "1drv.ms"):
        direct = url
        if host == "onedrive.live.com" and "download=1" not in parsed.query:
            sep = "&" if parsed.query else ""
            direct = urlunparse(parsed._replace(query=f"{parsed.query}{sep}download=1"))
        return _resolve_generic_direct(direct, "OneDrive") or None

    return None
