"""Universal link extraction, cloud-share resolvers, HTTP/FTP/Data probing, yt-dlp, and deep scraping."""

from __future__ import annotations

import base64
import ftplib
import mimetypes
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlencode, urljoin, urlparse, urlunparse

import httpx
from bs4 import BeautifulSoup

from .cookies import ydl_cookie_opts
from .platform_utils import find_7z, find_unrar
from .models import GrabbedItem

try:
    import yt_dlp
except ImportError:  # pragma: no cover
    yt_dlp = None  # type: ignore[assignment]


USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

# Note: keep ']' allowed inside URLs temporarily so [01-10] bracket patterns can be expanded!
URL_REGEX = re.compile(
    r"""(?:https?|hxxps?|ftps?|ftp)://[^\s"'<>]+|data:[a-zA-Z0-9.+/-]+(?:;base64)?,[A-Za-z0-9+/=%_-]+""",
    re.IGNORECASE,
)
B64_CANDIDATE_REGEX = re.compile(r"\b(aHR0cHM6Ly[A-Za-z0-9+/=]{8,}|aHR0cDov[A-Za-z0-9+/=]{8,}|ZnRwOi8v[A-Za-z0-9+/=]{8,})\b")
RANGE_PATTERN_REGEX = re.compile(r"\[(\d{1,5})-(\d{1,5})\]")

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

MEDIA_QUALITY_FORMATS: list[dict[str, str]] = [
    {"id": "best", "label": "Best Quality (Auto)", "ext": "mp4"},
    {"id": "2160p", "label": "4K Ultra HD (2160p)", "ext": "mp4"},
    {"id": "1080p", "label": "Full HD (1080p)", "ext": "mp4"},
    {"id": "720p", "label": "HD (720p)", "ext": "mp4"},
    {"id": "audio_mp3", "label": "Audio Only (MP3 320k)", "ext": "mp3"},
    {"id": "audio_flac", "label": "Audio Only (FLAC)", "ext": "flac"},
]


def expand_url_pattern(url: str, max_items: int = 200) -> list[str]:
    """Expand JDownloader-style numeric bracket patterns like file[01-10].zip."""
    match = RANGE_PATTERN_REGEX.search(url)
    if not match:
        return [url]
    start_s, end_s = match.group(1), match.group(2)
    start_n, end_n = int(start_s), int(end_s)
    if end_n < start_n or (end_n - start_n + 1) > max_items:
        return [url]
    width = len(start_s) if start_s.startswith("0") else 0
    prefix = url[: match.start()]
    suffix = url[match.end() :]
    expanded: list[str] = []
    for num in range(start_n, end_n + 1):
        token = str(num).zfill(width) if width > 0 else str(num)
        expanded.append(f"{prefix}{token}{suffix}")
    return expanded


def _decode_base64_urls(raw_text: str) -> str:
    """Decode standalone Base64-encoded http/https/ftp URL blocks in pasted text."""
    extras: list[str] = []
    for cand in B64_CANDIDATE_REGEX.findall(raw_text):
        padded = cand + "=" * ((4 - len(cand) % 4) % 4)
        try:
            decoded = base64.b64decode(padded).decode("utf-8", errors="ignore").strip()
            if decoded.startswith(("http://", "https://", "ftp://", "ftps://")):
                extras.append(decoded)
        except Exception:
            continue
    return f"{raw_text}\n" + "\n".join(extras) if extras else raw_text


def extract_urls(raw_text: str) -> list[str]:
    """Extract, de-obfuscate (hxxps/base64), expand [01-10] ranges, and deduplicate URLs."""
    if not raw_text:
        return []
    enriched = _decode_base64_urls(raw_text)
    seen: set[str] = set()
    urls: list[str] = []

    for match in URL_REGEX.findall(enriched):
        cleaned = match.rstrip(".,;:!?)\"'")
        # Strip trailing ']' only if unbalanced (not part of [01-10])
        if cleaned.endswith("]") and cleaned.count("[") < cleaned.count("]"):
            cleaned = cleaned.rstrip("]")

        lower = cleaned.lower()
        if lower.startswith("hxxp://"):
            cleaned = "http://" + cleaned[7:]
        elif lower.startswith("hxxps://"):
            cleaned = "https://" + cleaned[8:]

        for expanded in expand_url_pattern(cleaned):
            if expanded in seen:
                continue
            if expanded.lower().startswith("data:"):
                seen.add(expanded)
                urls.append(expanded)
                continue
            parsed = urlparse(expanded)
            if parsed.scheme.lower() in ("http", "https", "ftp", "ftps") and parsed.netloc:
                seen.add(expanded)
                urls.append(expanded)
    return urls


def normalize_share_url(url: str) -> str:
    """Transform common cloud/code share URLs into direct binary download URLs."""
    parsed = urlparse(url)
    host = parsed.netloc.lower()
    path = parsed.path

    # 1. GitHub blob -> raw.githubusercontent.com
    if host in ("github.com", "www.github.com"):
        parts = [p for p in path.split("/") if p]
        if len(parts) >= 4 and parts[2] == "blob":
            owner, repo, _, ref = parts[:4]
            rest = "/".join(parts[4:])
            if rest:
                return f"https://raw.githubusercontent.com/{owner}/{repo}/{ref}/{rest}"

    # 2. Google Drive file share -> direct usercontent download
    if host in ("drive.google.com", "docs.google.com"):
        file_m = re.search(r"/file/d/([a-zA-Z0-9_-]+)", path)
        qs = parse_qs(parsed.query)
        file_id = file_m.group(1) if file_m else (qs.get("id", [None])[0])
        if file_id and "/folders/" not in path:
            return f"https://drive.usercontent.google.com/download?id={file_id}&export=download&confirm=t"

    # 3. Dropbox share -> dl=1
    if host.endswith("dropbox.com") and ("/s/" in path or "/scl/fi/" in path):
        qs = parse_qs(parsed.query, keep_blank_values=True)
        qs["dl"] = ["1"]
        new_query = urlencode(qs, doseq=True)
        return urlunparse(parsed._replace(query=new_query))

    # 4. Pixeldrain -> direct API file download
    if host in ("pixeldrain.com", "www.pixeldrain.com"):
        pd_m = re.match(r"^/u/([a-zA-Z0-9_-]+)$", path)
        if pd_m:
            return f"https://pixeldrain.com/api/file/{pd_m.group(1)}?download"

    # 5. OneDrive share -> download=1
    if host in ("onedrive.live.com",) and "download=1" not in parsed.query:
        sep = "&" if parsed.query else ""
        return urlunparse(parsed._replace(query=f"{parsed.query}{sep}download=1"))

    return url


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


def _filename_from_url(url: str, content_type: str = "") -> str:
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


def _is_direct_extension(url: str) -> bool:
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


def _probe_http(url: str) -> dict[str, Any]:
    """Perform fast HEAD (with Range GET & Referer fallback) probe to inspect headers."""
    base_headers = {"User-Agent": USER_AGENT}
    with httpx.Client(
        follow_redirects=True,
        timeout=httpx.Timeout(12.0, connect=8.0),
        headers=base_headers,
    ) as client:
        resp: httpx.Response | None = None
        try:
            resp = client.head(url)
            if resp.status_code == 403:
                resp = client.head(url, headers={"Referer": origin_referer(url)})
            if resp.status_code in (403, 405, 501):
                resp = None
        except httpx.HTTPError:
            resp = None

        if resp is None:
            req_hdrs = {"Range": "bytes=0-0", "Referer": origin_referer(url)}
            with client.stream("GET", url, headers=req_hdrs) as stream_resp:
                return _extract_probe_info(stream_resp)
        return _extract_probe_info(resp)


def _extract_probe_info(resp: httpx.Response) -> dict[str, Any]:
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
    filename = cd_name or _filename_from_url(resolved_url, ctype)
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


def _analyze_ftp(url: str) -> list[GrabbedItem]:
    """Probe an FTP/FTPS URL cleanly using ftplib without crashing httpx."""
    parsed = urlparse(url)
    host = parsed.hostname or "ftp"
    port = parsed.port or (990 if parsed.scheme.lower() == "ftps" else 21)
    fname = sanitize_filename(Path(unquote(parsed.path)).name, "ftp_download.bin")
    size_bytes = 0
    try:
        ftp_cls = ftplib.FTP_TLS if parsed.scheme.lower() == "ftps" else ftplib.FTP
        ftp = ftp_cls()
        ftp.connect(host, port, timeout=8)
        ftp.login(parsed.username or "anonymous", parsed.password or "anonymous@")
        if isinstance(ftp, ftplib.FTP_TLS):
            ftp.prot_p()
        ftp.voidcmd("TYPE I")
        sz = ftp.size(unquote(parsed.path))
        if sz is not None and sz > 0:
            size_bytes = int(sz)
        ftp.quit()
    except Exception:
        pass
    return [
        GrabbedItem(
            url=url,
            resolved_url=url,
            filename=fname,
            package_name=host,
            size_bytes=size_bytes,
            engine="ftp",
            category=infer_category(fname),
            formats=[{"id": "best", "label": "FTP Binary", "ext": Path(fname).suffix.lstrip(".")}],
            selected_format="best",
            supports_range=True,
            status="ready",
        )
    ]


def _analyze_data_uri(url: str) -> list[GrabbedItem]:
    """Analyze a data: URI (e.g., embedded base64 image/document)."""
    header, _, payload = url.partition(",")
    mime = "application/octet-stream"
    if header.startswith("data:"):
        meta = header[5:]
        parts = meta.split(";")
        if parts and "/" in parts[0]:
            mime = parts[0].strip().lower()
    is_b64 = ";base64" in header.lower()
    try:
        raw = base64.b64decode(payload) if is_b64 else unquote(payload).encode("utf-8")
        size = len(raw)
    except Exception:
        size = 0
    ext = mimetypes.guess_extension(mime) or ".bin"
    fname = f"embedded_data{ext}"
    return [
        GrabbedItem(
            url=url,
            resolved_url=url,
            filename=fname,
            package_name="Embedded Data",
            size_bytes=size,
            engine="data",
            category=infer_category(fname, mime),
            formats=[{"id": "best", "label": "Embedded File", "ext": ext.lstrip(".")}],
            selected_format="best",
            supports_range=False,
            status="ready",
        )
    ]


class _SilentYdlLogger:
    def debug(self, msg: str) -> None:
        return

    def warning(self, msg: str) -> None:
        return

    def error(self, msg: str) -> None:
        return


_HEIGHT_CAPS: dict[str, int | None] = {"best": None, "2160p": 2160, "1080p": 1080, "720p": 720}
# Typical combined video bitrates (kbit/s) used only when real format data is unavailable
_TYPICAL_VIDEO_KBPS: dict[str, int] = {"best": 5000, "2160p": 16000, "1080p": 5000, "720p": 2500}


def estimate_media_sizes(info: dict[str, Any], duration: int) -> tuple[dict[str, int], bool]:
    """Estimate download size for every quality preset. Returns (sizes, is_estimate)."""
    formats = info.get("formats") or []

    def fsize(f: dict[str, Any]) -> int:
        exact = f.get("filesize") or f.get("filesize_approx")
        if exact:
            return int(exact)
        tbr = f.get("tbr") or 0
        if tbr and duration:
            return int(float(tbr) * 1000 / 8 * duration)
        return 0

    videos = [f for f in formats if f.get("vcodec") not in (None, "none") and f.get("height")]
    audios = [f for f in formats if f.get("vcodec") in (None, "none") and f.get("acodec") not in (None, "none")]
    best_audio = max(audios, key=lambda f: (f.get("abr") or f.get("tbr") or 0), default=None)
    audio_size = fsize(best_audio) if best_audio else 0

    sizes: dict[str, int] = {}
    exact_all = True
    if videos:
        for fid, cap in _HEIGHT_CAPS.items():
            pool = [f for f in videos if cap is None or int(f["height"]) <= cap]
            if not pool:
                pool = [min(videos, key=lambda f: int(f["height"]))]
            pick = max(pool, key=lambda f: (int(f["height"]), f.get("tbr") or 0))
            size = fsize(pick)
            if size and pick.get("acodec") in (None, "none"):
                size += audio_size
            if size:
                sizes[fid] = size
            else:
                exact_all = False
    if duration:
        sizes["audio_mp3"] = int(duration * 320_000 / 8)
        sizes["audio_flac"] = int(audio_size * 6) if audio_size else int(duration * 800_000 / 8)
        exact_all = False  # transcoded sizes are always approximate
        for fid, kbps in _TYPICAL_VIDEO_KBPS.items():
            if fid not in sizes:
                sizes[fid] = int(duration * (kbps + 128) * 1000 / 8)
    return sizes, not exact_all or not videos


def _apply_size_estimates(item: GrabbedItem, info: dict[str, Any], default_quality: str) -> None:
    duration = int(info.get("duration") or 0)
    sizes, estimated = estimate_media_sizes(info, duration)
    if not sizes:
        return
    item.size_by_format = sizes
    heights = [int(f["height"]) for f in (info.get("formats") or []) if f.get("height") and f.get("vcodec") not in (None, "none")]
    if heights:
        max_h = max(heights)
        # Small tolerance: ultra-wide / cropped uploads report e.g. 1072 for "1080p"
        floors = {"2160p": 2000, "1080p": 1000, "720p": 680}
        item.formats = [
            {**f, "available": max_h >= floors.get(f["id"], 0)} for f in item.formats
        ]
        if not next((f for f in item.formats if f["id"] == default_quality), {"available": True})["available"]:
            default_quality = "best"
            item.selected_format = "best"
    item.size_estimated = estimated or not (info.get("filesize") or info.get("filesize_approx"))
    item.size_bytes = sizes.get(default_quality, item.size_bytes)


def _analyze_with_ytdlp(
    url: str,
    default_quality: str = "best",
    cookies_browser: str = "none",
    cookies_file: str = "",
) -> list[GrabbedItem]:
    """Use yt-dlp to extract single video/audio or playlist entries."""
    if yt_dlp is None:
        return []
    ydl_opts: dict[str, Any] = {
        "quiet": True,
        "no_warnings": True,
        "logger": _SilentYdlLogger(),
        "skip_download": True,
        "extract_flat": "in_playlist",
        "ignoreerrors": True,
        "socket_timeout": 15,
    }
    ydl_opts.update(ydl_cookie_opts(cookies_browser, cookies_file))

    try:
        with yt_dlp.YoutubeDL(ydl_opts) as ydl:
            info = ydl.extract_info(url, download=False)
    except Exception:
        return []

    if not info:
        return []

    entries = info.get("entries")
    if entries is not None:
        pkg_name = sanitize_filename(info.get("title") or "Media Playlist", "Media Playlist")
        items: list[GrabbedItem] = []
        for entry in list(entries)[:150]:
            if not entry:
                continue
            entry_url = entry.get("webpage_url") or entry.get("url") or ""
            if not entry_url:
                continue
            if not entry_url.startswith(("http://", "https://")) and entry.get("ie_key"):
                continue
            title = sanitize_filename(entry.get("title") or "media", "media")
            ext = "mp3" if default_quality == "audio_mp3" else ("flac" if default_quality == "audio_flac" else (entry.get("ext") or "mp4"))
            fname = title if title.lower().endswith(f".{ext}") else f"{title}.{ext}"
            category = "audio" if default_quality.startswith("audio_") else "video"
            thumb = entry.get("thumbnail") or ""
            if not thumb and entry.get("thumbnails"):
                thumb = entry["thumbnails"][-1].get("url", "")
            items.append(
                GrabbedItem(
                    url=entry_url,
                    resolved_url=entry_url,
                    filename=fname,
                    package_name=pkg_name,
                    size_bytes=int(entry.get("filesize") or entry.get("filesize_approx") or 0),
                    engine="ytdlp",
                    category=category,
                    thumbnail=thumb,
                    duration=int(entry.get("duration") or 0),
                    uploader=str(entry.get("uploader") or entry.get("channel") or info.get("uploader") or ""),
                    formats=list(MEDIA_QUALITY_FORMATS),
                    selected_format=default_quality,
                    status="ready",
                )
            )
            _apply_size_estimates(items[-1], entry, default_quality)
        return items

    title = sanitize_filename(info.get("title") or "media", "media")
    ext = "mp3" if default_quality == "audio_mp3" else ("flac" if default_quality == "audio_flac" else (info.get("ext") or "mp4"))
    fname = title if title.lower().endswith(f".{ext}") else f"{title}.{ext}"
    size_bytes = int(info.get("filesize") or info.get("filesize_approx") or 0)
    category = "audio" if (default_quality.startswith("audio_") or info.get("vcodec") == "none") else "video"
    thumb = info.get("thumbnail") or ""
    if not thumb and info.get("thumbnails"):
        thumb = info["thumbnails"][-1].get("url", "")
    uploader = str(info.get("uploader") or info.get("channel") or urlparse(url).netloc)
    single = GrabbedItem(
            url=url,
            resolved_url=str(info.get("webpage_url") or url),
            filename=fname,
            package_name=uploader or "Media Downloads",
            size_bytes=size_bytes,
            engine="ytdlp",
            category=category,
            thumbnail=thumb,
            duration=int(info.get("duration") or 0),
            uploader=uploader,
            formats=list(MEDIA_QUALITY_FORMATS),
            selected_format=default_quality,
            status="ready",
        )
    _apply_size_estimates(single, info, default_quality)
    return [single]


def _scrape_download_links(url: str) -> list[GrabbedItem]:
    """Scan an HTML page (including MediaFire, GitHub Releases, directory listings) for files."""
    headers = {"User-Agent": USER_AGENT, "Referer": origin_referer(url)}
    try:
        with httpx.Client(
            follow_redirects=True,
            timeout=httpx.Timeout(12.0, connect=8.0),
            headers=headers,
        ) as client:
            resp = client.get(url)
            if resp.status_code >= 400:
                return []
            ctype = (resp.headers.get("content-type") or "").lower()
            if "html" not in ctype:
                return []
            base_url = str(resp.url)
            soup = BeautifulSoup(resp.text, "lxml")
    except Exception:
        return []

    # Special direct-button extraction for MediaFire file pages
    mf_btn = soup.find("a", {"id": "downloadButton"})
    if mf_btn and mf_btn.get("href"):
        mf_href = str(mf_btn.get("href")).strip()
        if mf_href.startswith(("http://", "https://")):
            fname = _filename_from_url(mf_href)
            return [
                GrabbedItem(
                    url=url,
                    resolved_url=mf_href,
                    filename=fname,
                    package_name="MediaFire",
                    size_bytes=0,
                    engine="http",
                    category=infer_category(fname),
                    formats=[{"id": "best", "label": "Direct File", "ext": Path(fname).suffix.lstrip(".")}],
                    selected_format="best",
                    status="ready",
                )
            ]

    title_tag = soup.find("title")
    page_title = sanitize_filename(
        title_tag.get_text(strip=True) if title_tag else urlparse(url).netloc,
        urlparse(url).netloc or "Web Page",
    )[:64]

    found_urls: list[str] = []
    seen: set[str] = set()

    for tag, attr in (
        ("a", "href"),
        ("video", "src"),
        ("audio", "src"),
        ("source", "src"),
    ):
        for el in soup.find_all(tag):
            raw_ref = el.get(attr)
            if not raw_ref or not isinstance(raw_ref, str):
                continue
            raw_ref = raw_ref.strip()
            if raw_ref.startswith(("#", "javascript:", "mailto:", "data:")):
                continue
            abs_url = normalize_share_url(urljoin(base_url, raw_ref))
            if abs_url in seen:
                continue
            if _is_direct_extension(abs_url):
                seen.add(abs_url)
                found_urls.append(abs_url)

    items: list[GrabbedItem] = []
    for link in found_urls[:100]:
        fname = _filename_from_url(link)
        items.append(
            GrabbedItem(
                url=link,
                resolved_url=link,
                filename=fname,
                package_name=page_title,
                size_bytes=0,
                engine="http",
                category=infer_category(fname),
                formats=[{"id": "best", "label": "Direct File", "ext": Path(fname).suffix.lstrip(".")}],
                selected_format="best",
                status="ready",
            )
        )
    return items


def analyze_url(
    url: str,
    deep_page_scan: bool = True,
    default_quality: str = "best",
    cookies_browser: str = "none",
    cookies_file: str = "",
) -> list[GrabbedItem]:
    """Analyze any URL (HTTP/HTTPS, FTP/FTPS, Data URI, Cloud Share, Media, Webpage) into GrabbedItems."""
    if url.lower().startswith("data:"):
        return _analyze_data_uri(url)

    parsed_orig = urlparse(url)
    if parsed_orig.scheme.lower() in ("ftp", "ftps"):
        return _analyze_ftp(url)

    effective_url = normalize_share_url(url)
    parsed = urlparse(effective_url)
    host_pkg = parsed_orig.netloc.split(":")[0] or "Direct Downloads"

    # Fast path for streaming manifests (.m3u8/.mpd)
    path_lower = unquote(parsed.path).lower()
    if path_lower.endswith((".m3u8", ".mpd")):
        media_items = _analyze_with_ytdlp(
            effective_url, default_quality=default_quality, cookies_browser=cookies_browser,
            cookies_file=cookies_file,
        )
        if media_items:
            return media_items

    probe: dict[str, Any] | None = None
    try:
        probe = _probe_http(effective_url)
    except Exception:
        probe = None

    # Phase A: Direct binary/file download
    if probe is not None:
        is_direct_file = (
            probe["is_attachment"]
            or (probe["content_type"] and not probe["is_html"])
            or _is_direct_extension(probe["resolved_url"])
        )
        if is_direct_file and not probe["is_html"]:
            fname = probe["filename"]
            cat = infer_category(fname, probe["content_type"])
            return [
                GrabbedItem(
                    url=url,
                    resolved_url=probe["resolved_url"],
                    filename=fname,
                    package_name=host_pkg,
                    size_bytes=int(probe["content_length"] or 0),
                    engine="http",
                    category=cat,
                    formats=[{"id": "best", "label": "Original File", "ext": Path(fname).suffix.lstrip(".")}],
                    selected_format="best",
                    supports_range=bool(probe["supports_range"]),
                    status="ready",
                )
            ]

    # Phase B: yt-dlp universal media extractor (1000+ sites)
    media_items = _analyze_with_ytdlp(
        url, default_quality=default_quality, cookies_browser=cookies_browser,
            cookies_file=cookies_file,
    )
    if media_items:
        return media_items

    # Phase C: Deep HTML page scraping for downloadable assets
    if deep_page_scan and (probe is None or probe["is_html"]):
        scraped = _scrape_download_links(effective_url)
        if scraped:
            return scraped

    # Phase D: Resilient fallback so no link is ever dropped
    fallback_name = probe["filename"] if probe else _filename_from_url(effective_url)
    return [
        GrabbedItem(
            url=url,
            resolved_url=probe["resolved_url"] if probe else effective_url,
            filename=fallback_name,
            package_name=host_pkg,
            size_bytes=int(probe["content_length"] or 0) if probe else 0,
            engine="http",
            category=infer_category(fallback_name, probe["content_type"] if probe else ""),
            formats=[{"id": "best", "label": "Original File", "ext": Path(fallback_name).suffix.lstrip(".")}],
            selected_format="best",
            supports_range=bool(probe["supports_range"]) if probe else False,
            status="ready",
        )
    ]


def get_engine_status() -> list[dict[str, Any]]:
    """Inspect installed engines and binary extractors for the Help dialog."""
    engines: list[dict[str, Any]] = [
        {
            "name": "Multi-Chunk HTTP/HTTPS + Cloud Resolver",
            "available": True,
            "version": f"httpx {httpx.__version__} (16 chunks + GDrive/Dropbox/GitHub/FTP)",
            "role": "Segmented downloads, Range resume, FTP/FTPS, Base64 & cloud share links",
        }
    ]

    if yt_dlp is not None:
        yt_ver = getattr(getattr(yt_dlp, "version", None), "__version__", "installed")
        engines.append(
            {
                "name": "yt-dlp Universal Media Extractor",
                "available": True,
                "version": str(yt_ver),
                "role": "1,000+ video/audio sites, playlists, HLS/DASH streams & browser cookies",
            }
        )
    else:
        engines.append(
            {
                "name": "yt-dlp Universal Media Extractor",
                "available": False,
                "version": "Not installed",
                "role": "Streaming video/audio extraction",
            }
        )

    for binary, label, role in (
        ("ffmpeg", "FFmpeg Muxer & Transcoder", "Merging 4K/1080p streams & MP3/FLAC extraction"),
        ("7z", "7-Zip Archive Extractor", "Auto-extracting .7z, .zip, .iso, and split archives"),
        ("unrar", "UnRAR Extractor", "Auto-extracting .rar archives"),
        ("unzip", "Info-ZIP Extractor", "Fast .zip archive fallback"),
    ):
        path = (find_7z() if binary == "7z" else find_unrar() if binary == "unrar" else shutil.which(binary))
        version = "Missing"
        if path:
            version = "Installed"
            if binary == "ffmpeg":
                try:
                    out = subprocess.check_output(
                        [path, "-version"], text=True, stderr=subprocess.STDOUT, timeout=2
                    )
                    first_line = out.splitlines()[0] if out else ""
                    if first_line:
                        version = first_line.replace("ffmpeg version ", "").split(" ")[0]
                except Exception:
                    pass
        engines.append(
            {
                "name": label,
                "available": bool(path),
                "version": version,
                "role": role,
            }
        )
    return engines
