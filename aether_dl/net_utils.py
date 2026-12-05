"""Shared HTTP probing, filename sanitization, and MIME/category helpers."""

from __future__ import annotations

import mimetypes
import re
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

import httpx

USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

ARCHIVE_EXTS = {
    ".zip", ".tar", ".gz", ".tgz", ".bz2", ".tbz2", ".xz", ".txz",
    ".7z", ".rar", ".zst", ".lz4", ".iso", ".img",
}
VIDEO_EXTS = {
    ".mp4", ".mkv", ".webm", ".avi", ".mov", ".flv", ".wmv", ".m4v",
    ".ts", ".m3u8", ".mpd",
}
AUDIO_EXTS = {
    ".mp3", ".flac", ".wav", ".ogg", ".opus", ".m4a", ".aac", ".wma", ".alac",
}
SOFTWARE_EXTS = {
    ".appimage", ".deb", ".rpm", ".flatpak", ".flatpakref", ".snap",
    ".exe", ".msi", ".dmg", ".pkg", ".apk", ".bin", ".run", ".sh", ".jar", ".whl",
}
DOCUMENT_EXTS = {
    ".pdf", ".epub", ".mobi", ".azw3", ".doc", ".docx", ".xls", ".xlsx",
    ".ppt", ".pptx", ".csv", ".txt", ".md", ".json", ".xml", ".odt",
}
IMAGE_EXTS = {
    ".png", ".jpg", ".jpeg", ".webp", ".gif", ".svg", ".bmp", ".tiff",
    ".avif", ".heic", ".raw", ".psd",
}

ALL_DOWNLOAD_EXTS = (
    ARCHIVE_EXTS
    | VIDEO_EXTS
    | AUDIO_EXTS
    | SOFTWARE_EXTS
    | DOCUMENT_EXTS
    | IMAGE_EXTS
)


def sanitize_filename(name: str, fallback: str = "download") -> str:
    """Make a filename safe for Linux filesystems without dropping extensions."""
    cleaned = unquote(name).strip().replace("\x00", "")
    cleaned = cleaned.split("/")[-1].split("\\")[-1]
    cleaned = re.sub(r'[<>:"|?*]+', "_", cleaned)
    cleaned = cleaned.strip(" .")
    return cleaned or fallback


def parse_content_disposition(header_val: str | None) -> str | None:
    """Extract filename from Content-Disposition (supports RFC 5987 filename*=)."""
    if not header_val:
        return None
    rfc5987 = re.search(r"filename\*\s*=\s*(?:UTF-8|utf-8)?''([^;]+)", header_val)
    if rfc5987:
        return sanitize_filename(unquote(rfc5987.group(1)))
    quoted = re.search(r'filename\s*=\s*"([^"]+)"', header_val)
    if quoted:
        return sanitize_filename(quoted.group(1))
    unquoted = re.search(r"filename\s*=\s*([^;\s]+)", header_val)
    if unquoted:
        return sanitize_filename(unquoted.group(1))
    return None


def infer_category(filename: str, content_type: str = "") -> str:
    """Infer semantic category from filename extension and MIME type."""
    lower = filename.lower()
    ext = Path(lower).suffix
    if lower.endswith((".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst")):
        return "archive"
    if ext in ARCHIVE_EXTS:
        return "archive"
    if ext in VIDEO_EXTS or content_type.startswith("video/"):
        return "video"
    if ext in AUDIO_EXTS or content_type.startswith("audio/"):
        return "audio"
    if ext in SOFTWARE_EXTS:
        return "software"
    if ext in DOCUMENT_EXTS or content_type == "application/pdf":
        return "document"
    if ext in IMAGE_EXTS or content_type.startswith("image/"):
        return "image"
    if "zip" in content_type or "tar" in content_type or "compressed" in content_type:
        return "archive"
    return "other"


def filename_from_url(url: str, content_type: str = "") -> str:
    """Derive a sensible filename from URL path and optional MIME type."""
    parsed = urlparse(url)
    candidate = sanitize_filename(Path(unquote(parsed.path)).name, "")
    if not candidate or candidate in ("download", "uc"):
        host = parsed.netloc.split(":")[0] or "download"
        ext = ""
        if content_type and not content_type.startswith("text/html"):
            ext = mimetypes.guess_extension(content_type.split(";")[0].strip()) or ""
        return sanitize_filename(f"{host}{ext}", "download")
    if "." not in candidate and content_type and not content_type.startswith("text/html"):
        ext = mimetypes.guess_extension(content_type.split(";")[0].strip()) or ""
        if ext:
            candidate = f"{candidate}{ext}"
    return candidate


def is_direct_extension(url: str) -> bool:
    """Return True if the URL path ends with a recognized downloadable file extension."""
    path_lower = unquote(urlparse(url).path).lower()
    if path_lower.endswith((".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst")):
        return True
    return Path(path_lower).suffix in ALL_DOWNLOAD_EXTS


def origin_referer(url: str) -> str:
    """Build a polite origin Referer header for hotlink-protected servers."""
    p = urlparse(url)
    if p.scheme in ("http", "https") and p.netloc:
        return f"{p.scheme}://{p.netloc}/"
    return ""


def extract_probe_info(resp: httpx.Response) -> dict[str, Any]:
    """Normalize HTTP response headers into a probe metadata dictionary."""
    ctype = (resp.headers.get("content-type") or "").split(";")[0].strip().lower()
    cdisp = resp.headers.get("content-disposition") or ""
    clen = 0
    content_range = resp.headers.get("content-range") or ""
    if "/" in content_range:
        total_part = content_range.rsplit("/", 1)[-1].strip()
        if total_part.isdigit():
            clen = int(total_part)
    if clen == 0:
        raw_len = resp.headers.get("content-length") or ""
        if raw_len.isdigit():
            clen = int(raw_len)
    accept_ranges = (resp.headers.get("accept-ranges") or "").lower()
    supports_range = "bytes" in accept_ranges or bool(content_range)
    resolved_url = str(resp.url)
    cd_name = parse_content_disposition(cdisp)
    filename = cd_name or filename_from_url(resolved_url, ctype)
    is_attachment = "attachment" in cdisp.lower()
    return {
        "status_code": resp.status_code,
        "resolved_url": resolved_url,
        "content_type": ctype,
        "content_length": clen,
        "supports_range": supports_range,
        "filename": filename,
        "is_attachment": is_attachment,
        "is_html": ctype in ("text/html", "application/xhtml+xml"),
    }


def probe_http(
    url: str,
    extra_headers: dict[str, str] | None = None,
    user_agent: str | None = None,
    cookies: Any = None,
) -> dict[str, Any]:
    """Perform fast HEAD (with Range GET & Referer fallback) probe to inspect headers."""
    base_headers: dict[str, str] = {"User-Agent": user_agent or USER_AGENT}
    if extra_headers:
        base_headers.update(extra_headers)

    with httpx.Client(
        follow_redirects=True,
        timeout=httpx.Timeout(12.0, connect=8.0),
        headers=base_headers,
        cookies=cookies,
    ) as client:
        resp: httpx.Response | None = None
        try:
            resp = client.head(url)
            if resp.status_code == 403 and "Referer" not in base_headers:
                resp = client.head(url, headers={"Referer": origin_referer(url)})
            if resp.status_code in (403, 405, 501):
                resp = None
        except httpx.HTTPError:
            resp = None

        if resp is None:
            req_hdrs = {"Range": "bytes=0-0"}
            if "Referer" not in base_headers:
                req_hdrs["Referer"] = origin_referer(url)
            with client.stream("GET", url, headers=req_hdrs) as stream_resp:
                return extract_probe_info(stream_resp)
        return extract_probe_info(resp)


def detect_captcha_or_challenge(html_text: str, status_code: int = 200) -> str | None:
    """Detect interactive anti-bot or CAPTCHA gates so we can report them honestly."""
    lower = html_text.lower()
    if status_code in (403, 429, 503):
        if "cf-turnstile" in lower or "challenge-platform" in lower or "just a moment..." in lower or "<title>just a moment" in lower:
            return "Blocked by Cloudflare anti-bot challenge — open the link in your browser to download."
    if any(
        marker in lower
        for marker in (
            "are you a human",
            "human verification",
            "verify you are human",
            "bot verification",
            "please verify that you are human",
        )
    ):
        return "Blocked by anti-bot verification ('Are you a human?') — open in your browser or refresh browser cookies after solving."
    if "cf-turnstile" in lower or "g-recaptcha" in lower or "h-captcha" in lower:
        if "downloadbutton" not in lower:
            return "Requires CAPTCHA verification in a web browser."
    return None
