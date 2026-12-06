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


def _truncate_utf8_filename(name: str, max_bytes: int = 240) -> str:
    """Truncate filename to <= max_bytes UTF-8 bytes while preserving extension (including .tar.*)."""
    if len(name.encode("utf-8")) <= max_bytes:
        return name
    lower = name.lower()
    suffix = ""
    for comp in (".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst"):
        if lower.endswith(comp):
            suffix = name[-len(comp):]
            break
    if not suffix:
        p = Path(name)
        if p.suffix and len(p.suffix.encode("utf-8")) <= 32:
            suffix = p.suffix
    stem = name[: len(name) - len(suffix)] if suffix else name
    budget = max(1, max_bytes - len(suffix.encode("utf-8")))
    encoded = stem.encode("utf-8")[:budget]
    trimmed_stem = encoded.decode("utf-8", errors="ignore").rstrip(" .")
    return (trimmed_stem or "file") + suffix


def sanitize_filename(name: str, fallback: str = "download", *, unquote_name: bool = True) -> str:
    """Make a filename safe for Linux filesystems without dropping extensions."""
    raw = unquote(name) if unquote_name else str(name)
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", "", raw).strip()
    cleaned = cleaned.split("/")[-1].split("\\")[-1]
    cleaned = re.sub(r'[<>:"|?*]+', "_", cleaned)
    cleaned = cleaned.strip(" .")
    if not cleaned:
        return fallback
    return _truncate_utf8_filename(cleaned, max_bytes=240)


def parse_content_disposition(header_val: str | None) -> str | None:
    """Extract filename from Content-Disposition (supports RFC 5987 filename*= & language tags)."""
    if not header_val:
        return None
    rfc5987 = re.search(r"(?:^|[;\s])filename\*\s*=\s*([^']*)'[^']*'([^;]+)", header_val, re.IGNORECASE)
    if rfc5987:
        charset = (rfc5987.group(1) or "utf-8").strip() or "utf-8"
        raw_val = rfc5987.group(2).strip().strip('"')
        try:
            decoded = unquote(raw_val, encoding=charset, errors="replace")
        except LookupError:
            decoded = unquote(raw_val)
        cleaned = sanitize_filename(decoded, "", unquote_name=False)
        if cleaned:
            return cleaned
    quoted = re.search(r'(?:^|[;\s])filename\s*=\s*"([^"]*)"', header_val, re.IGNORECASE)
    if quoted:
        cleaned = sanitize_filename(quoted.group(1), "", unquote_name=False)
        return cleaned or None
    unquoted = re.search(r"(?:^|[;\s])filename\s*=\s*([^;]+)", header_val, re.IGNORECASE)
    if unquoted:
        raw_val = unquoted.group(1).strip().strip('"').strip("'")
        cleaned = sanitize_filename(raw_val, "", unquote_name=False)
        return cleaned or None
    return None


_SPLIT_ARCHIVE_RE = re.compile(
    r"(?:\.(?:7z|zip|rar|tar\.(?:gz|xz|bz2|zst))\.\d{3}|\.part\d+\.rar|\.r\d{2})$",
    re.IGNORECASE,
)


def infer_category(filename: str, content_type: str = "") -> str:
    """Infer semantic category from filename extension and MIME type."""
    lower = filename.lower()
    ext = Path(lower).suffix
    if lower.endswith((".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst")) or _SPLIT_ARCHIVE_RE.search(lower):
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
    candidate = sanitize_filename(Path(unquote(parsed.path)).name, "", unquote_name=False)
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
    if path_lower.endswith((".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst")) or _SPLIT_ARCHIVE_RE.search(path_lower):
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
    if clen == 0 and resp.status_code != 206 and not content_range:
        raw_len = resp.headers.get("content-length") or ""
        if raw_len.isdigit():
            clen = int(raw_len)
    accept_ranges = (resp.headers.get("accept-ranges") or "").lower()
    supports_range = (
        ("bytes" in accept_ranges or (resp.status_code == 206 and bool(content_range)))
        and resp.status_code < 400
    )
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
        "has_content_disposition": bool(cd_name),
        "is_attachment": is_attachment,
        "is_html": ctype in ("text/html", "application/xhtml+xml"),
        "etag": (resp.headers.get("etag") or "").strip(),
        "last_modified": (resp.headers.get("last-modified") or "").strip(),
    }


def probe_http(
    url: str,
    extra_headers: dict[str, str] | None = None,
    user_agent: str | None = None,
    cookies: Any = None,
) -> dict[str, Any]:
    """Perform fast HEAD (with Range GET & Referer fallback) probe to inspect headers."""
    base_headers: dict[str, str] = {
        "User-Agent": user_agent or USER_AGENT,
        "Accept-Encoding": "identity",
    }
    if extra_headers:
        lower_existing = {k.lower(): k for k in base_headers}
        for k, v in extra_headers.items():
            prev_k = lower_existing.get(k.lower())
            if prev_k and prev_k != k:
                del base_headers[prev_k]
            base_headers[k] = v
            lower_existing[k.lower()] = k
    has_referer = any(k.lower() == "referer" for k in base_headers)

    with httpx.Client(
        follow_redirects=True,
        timeout=httpx.Timeout(12.0, connect=8.0),
        headers=base_headers,
        cookies=cookies,
    ) as client:
        resp: httpx.Response | None = None
        try:
            resp = client.head(url)
            if resp.status_code == 403 and not has_referer:
                resp = client.head(url, headers={"Referer": origin_referer(url)})
            if resp.status_code in (400, 403, 404, 405, 500, 501, 502, 503):
                resp = None
        except httpx.HTTPError:
            resp = None

        if resp is None:
            req_hdrs = {"Range": "bytes=0-0"}
            if not has_referer:
                req_hdrs["Referer"] = origin_referer(url)
            with client.stream("GET", url, headers=req_hdrs) as stream_resp:
                if stream_resp.status_code not in (403, 416, 501):
                    return extract_probe_info(stream_resp)
            # Plain streaming GET fallback when server rejects both HEAD and Range (e.g. 0-byte file or strict non-Range)
            plain_hdrs = {} if has_referer else {"Referer": origin_referer(url)}
            with client.stream("GET", url, headers=plain_hdrs) as plain_resp:
                return extract_probe_info(plain_resp)

        head_info = extract_probe_info(resp)
        head_ar = (resp.headers.get("accept-ranges") or "").lower()
        need_range_check = (
            200 <= resp.status_code < 300
            and not head_info["is_html"]
            and "none" not in head_ar
            and ("bytes" not in head_ar or head_info["content_length"] == 0)
        )
        if need_range_check:
            req_hdrs = {"Range": "bytes=0-0"}
            if not has_referer:
                req_hdrs["Referer"] = origin_referer(url)
            try:
                probe_url = str(resp.url) or url
                with client.stream("GET", probe_url, headers=req_hdrs) as stream_resp:
                    if 200 <= stream_resp.status_code < 300:
                        range_info = extract_probe_info(stream_resp)
                        if not range_info["is_html"]:
                            merged = dict(head_info)
                            if range_info["supports_range"]:
                                merged["supports_range"] = True
                            if range_info["content_length"] > 0:
                                merged["content_length"] = range_info["content_length"]
                            if range_info["resolved_url"]:
                                merged["resolved_url"] = range_info["resolved_url"]
                            if range_info["status_code"] == 206:
                                merged["status_code"] = 206
                            if range_info["etag"] and not merged["etag"]:
                                merged["etag"] = range_info["etag"]
                            if range_info["last_modified"] and not merged["last_modified"]:
                                merged["last_modified"] = range_info["last_modified"]
                            if range_info.get("has_content_disposition"):
                                merged["has_content_disposition"] = True
                                if range_info["filename"]:
                                    merged["filename"] = range_info["filename"]
                            if range_info["is_attachment"]:
                                merged["is_attachment"] = True
                                if range_info["filename"]:
                                    merged["filename"] = range_info["filename"]
                            return merged
            except httpx.HTTPError:
                pass
        return head_info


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
