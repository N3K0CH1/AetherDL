# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Portions contributed by flychscake under the MIT License — see LICENSE and NOTICE.
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply to N3K0CH1's work — see NOTICE.

"""Core data models for AetherDL."""

from __future__ import annotations

import math
import os
import re
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


VALID_COOKIES_BROWSERS = ("none", "file", "firefox", "librewolf", "waterfox", "chrome", "chromium", "brave", "edge", "vivaldi", "opera")
VALID_TORRENT_ENGINES = ("auto", "libtorrent", "qbittorrent", "transmission", "rtorrent", "aria2c")
VALID_CAPTURE_BROWSERS = ("auto", "chrome", "chromium", "brave", "vivaldi", "edge", "opera", "webkit")
VALID_DEBRID_PROVIDERS = ("none", "realdebrid", "alldebrid", "torbox", "debridlink", "premiumize")
VALID_LANGUAGES = ("auto", "en", "de", "es", "fr", "pt", "it", "ru", "pl", "tr", "ja", "zh", "ko")
VALID_PROXY_MODES = ("off", "auto_rotate", "always_proxy")

_URL_CREDS_RE = re.compile(r"\b((?:https?|socks5h?|socks4a?|ftp)://)([^/\s]+)@", re.IGNORECASE)
_BARE_CREDS_RE = re.compile(r"(?<![A-Za-z0-9._:/-])([^/\s:@]+:[^/\s]+)@(?=[A-Za-z0-9.\[-])")
_COLON_FOUR_CREDS_RE = re.compile(
    r"\b((?:\d{1,3}\.){3}\d{1,3}|(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}):(\d{2,5}):([^\s:]+):([^\s]+)"
)
_IPV6_COLON_CREDS_RE = re.compile(r"(\[[^\]]+\]):(\d{2,5}):([^\s:]+):([^\s]+)")


def _sanitize_route_label(label: str) -> str:
    """Ensure route_label never contains embedded proxy credentials."""
    if not label:
        return ""
    s = str(label)
    if "@" not in s and ":" not in s:
        return s.strip()
    cleaned = _URL_CREDS_RE.sub(r"\1", s)
    cleaned = _BARE_CREDS_RE.sub("", cleaned)
    cleaned = _IPV6_COLON_CREDS_RE.sub(r"\1:\2", cleaned)
    cleaned = _COLON_FOUR_CREDS_RE.sub(r"\1:\2", cleaned)
    return cleaned.strip()


def _as_int(raw: Any, default: int = 0) -> int:
    """Coerce a possibly-corrupted persisted value to int without ever raising (SQLite is loosely typed)."""
    if raw is None or raw == "":
        return default
    if isinstance(raw, bool):
        return int(raw)
    try:
        return int(raw)
    except (TypeError, ValueError, OverflowError):
        try:
            return int(float(raw))
        except (TypeError, ValueError, OverflowError):
            return default


def _as_float(raw: Any, default: float = 0.0) -> float:
    if raw is None or raw == "":
        return default
    try:
        val = float(raw)
    except (TypeError, ValueError, OverflowError):
        return default
    return val if val == val and val not in (float("inf"), float("-inf")) else default


def _clean_chunks(raw: Any) -> list[dict[str, int]]:
    """Keep only well-formed {id,start,end,current} chunk dicts so a corrupted chunks_json can never crash resume."""
    if not isinstance(raw, (list, tuple)):
        return []
    out: list[dict[str, int]] = []
    for idx, ch in enumerate(raw):
        if not isinstance(ch, dict) or "start" not in ch or "end" not in ch:
            return []
        start = _as_int(ch.get("start"), -1)
        end = _as_int(ch.get("end"), -1)
        cur = _as_int(ch.get("current", start), start)
        if start < 0 or end < start - 1:
            return []
        out.append({"id": _as_int(ch.get("id", idx), idx), "start": start, "end": end, "current": max(start, min(cur, end + 1))})
    return out


def default_download_dir() -> str:
    """Return the user's (possibly localized) Downloads directory or the home fallback."""
    from .platform_utils import xdg_download_dir

    try:
        dl = xdg_download_dir()
        if dl.exists() or os.access(dl.parent, os.W_OK):
            return str(dl)
    except OSError:
        pass
    return str(Path.home())


@dataclass
class DownloadItem:
    """Represents a queued, active, paused, completed, or failed download."""

    url: str
    filename: str
    save_dir: str
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    resolved_url: str = ""
    package_name: str = "Direct Downloads"
    engine: str = "http"  # "http" | "ytdlp" | "ftp" | "data"
    format_id: str = "best"
    quality_label: str = "Original"
    category: str = "other"  # video | audio | archive | software | document | image | other
    thumbnail: str = ""
    total_bytes: int = 0
    downloaded_bytes: int = 0
    speed_bps: float = 0.0
    eta_seconds: int = 0
    status: str = "queued"  # queued | downloading | paused | extracting | completed | failed
    error: str = ""
    chunks: list[dict[str, int]] = field(default_factory=list)
    supports_range: bool = False
    created_at: float = field(default_factory=time.time)
    completed_at: float | None = None
    auto_extract: bool = True
    priority: int = 0
    sha256: str = ""
    bitrate_kbps: int = 0
    is_live: bool = False
    live_from_start: bool = False
    container: str = "auto"
    codec: str = "auto"
    ydl_format_spec: str = ""
    extra_headers: dict[str, str] = field(default_factory=dict)
    host_key: str = ""
    quota_reset_at: float = 0.0
    seeders: int = 0
    peers: int = 0
    upload_bps: float = 0.0
    share_ratio: float = 0.0
    torrent_gid: str = ""
    etag: str = ""
    last_modified: str = ""
    password_protected: bool = False
    uploaded_bytes: int = 0
    seeding_elapsed_secs: float = 0.0
    route_id: str = "direct"
    route_label: str = ""
    extracted_dir: str = ""

    def to_dict(self, *, for_ui: bool = False) -> dict[str, Any]:
        res_url = self.resolved_url
        if for_ui and res_url.startswith("torrent-b64://"):
            res_url = ""
        eff_route_id = str(self.route_id or "direct").strip() or "direct"
        eff_route_label = "" if eff_route_id == "direct" else _sanitize_route_label(self.route_label)
        return {
            "url": self.url,
            "filename": self.filename,
            "package_name": self.package_name,
            "save_dir": self.save_dir,
            "id": self.id,
            "resolved_url": res_url,
            "engine": self.engine,
            "format_id": self.format_id,
            "quality_label": self.quality_label,
            "category": self.category,
            "thumbnail": self.thumbnail,
            "total_bytes": self.total_bytes,
            "downloaded_bytes": self.downloaded_bytes,
            "speed_bps": self.speed_bps,
            "eta_seconds": self.eta_seconds,
            "status": self.status,
            "error": self.error,
            "chunks": [dict(c) for c in self.chunks] if self.chunks else [],
            "supports_range": self.supports_range,
            "created_at": self.created_at,
            "completed_at": self.completed_at,
            "auto_extract": self.auto_extract,
            "priority": self.priority,
            "sha256": self.sha256,
            "bitrate_kbps": self.bitrate_kbps,
            "is_live": self.is_live,
            "live_from_start": self.live_from_start,
            "container": self.container,
            "codec": self.codec,
            "ydl_format_spec": self.ydl_format_spec,
            "extra_headers": {} if for_ui else dict(self.extra_headers or {}),
            "host_key": self.host_key,
            "quota_reset_at": self.quota_reset_at,
            "seeders": self.seeders,
            "peers": self.peers,
            "upload_bps": self.upload_bps,
            "share_ratio": self.share_ratio,
            "torrent_gid": self.torrent_gid,
            "etag": self.etag,
            "last_modified": self.last_modified,
            "password_protected": self.password_protected,
            "uploaded_bytes": self.uploaded_bytes,
            "seeding_elapsed_secs": self.seeding_elapsed_secs,
            "route_id": eff_route_id,
            "route_label": eff_route_label,
            "extracted_dir": str(self.extracted_dir or ""),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "DownloadItem":
        raw_headers = data.get("extra_headers") or {}
        raw_chunks = data.get("chunks") or []
        clean_chunks = _clean_chunks(raw_chunks)
        # Corrupted chunk map next to a (possibly preallocated, zero-filled) .aetherpart: never trust the byte
        # counter either, so resume restarts cleanly instead of mistaking zero-filled extents for real data.
        chunks_corrupt = bool(raw_chunks) and not clean_chunks
        return cls(
            id=str(data.get("id") or uuid.uuid4().hex[:12]),
            url=str(data.get("url", "")),
            resolved_url=str(data.get("resolved_url", "")),
            filename=str(data.get("filename", "download")),
            package_name=str(data.get("package_name", "Direct Downloads")),
            save_dir=str(data.get("save_dir") or default_download_dir()),
            engine=str(data.get("engine", "http")),
            format_id=str(data.get("format_id", "best")),
            quality_label=str(data.get("quality_label", "Original")),
            category=str(data.get("category", "other")),
            thumbnail=str(data.get("thumbnail", "")),
            total_bytes=max(0, _as_int(data.get("total_bytes", 0))),
            downloaded_bytes=0 if chunks_corrupt else max(0, _as_int(data.get("downloaded_bytes", 0))),
            speed_bps=max(0.0, _as_float(data.get("speed_bps", 0.0))),
            eta_seconds=max(0, _as_int(data.get("eta_seconds", 0))),
            status=str(data.get("status", "queued")),
            error=str(data.get("error", "")),
            chunks=clean_chunks,
            supports_range=bool(data.get("supports_range", False)),
            created_at=_as_float(data.get("created_at"), 0.0) or time.time(),
            completed_at=(_as_float(data.get("completed_at"), 0.0) or None) if data.get("completed_at") is not None else None,
            auto_extract=bool(data.get("auto_extract", True)),
            priority=_as_int(data.get("priority", 0)),
            sha256=str(data.get("sha256", "") or ""),
            bitrate_kbps=max(0, _as_int(data.get("bitrate_kbps", 0))),
            is_live=bool(data.get("is_live", False)),
            live_from_start=bool(data.get("live_from_start", False)),
            container=str(data.get("container", "auto") or "auto"),
            codec=str(data.get("codec", "auto") or "auto"),
            ydl_format_spec=str(data.get("ydl_format_spec", "") or ""),
            extra_headers={str(k): str(v) for k, v in raw_headers.items()} if isinstance(raw_headers, dict) else {},
            host_key=str(data.get("host_key", "") or ""),
            quota_reset_at=max(0.0, _as_float(data.get("quota_reset_at", 0.0))),
            seeders=max(0, _as_int(data.get("seeders", 0))),
            peers=max(0, _as_int(data.get("peers", 0))),
            upload_bps=max(0.0, _as_float(data.get("upload_bps", 0.0))),
            share_ratio=max(0.0, _as_float(data.get("share_ratio", 0.0))),
            torrent_gid=str(data.get("torrent_gid", "") or ""),
            etag=str(data.get("etag", "") or ""),
            last_modified=str(data.get("last_modified", "") or ""),
            password_protected=bool(data.get("password_protected", False)),
            uploaded_bytes=max(0, _as_int(data.get("uploaded_bytes", 0))),
            seeding_elapsed_secs=max(0.0, _as_float(data.get("seeding_elapsed_secs", 0.0))),
            route_id=(eff_rid := (str(data.get("route_id") or "direct").strip() or "direct")),
            route_label="" if eff_rid == "direct" else _sanitize_route_label(str(data.get("route_label", "") or "")),
            extracted_dir=str(data.get("extracted_dir", "") or ""),
        )


@dataclass
class GrabbedItem:
    """Staged item inside LinkGrabber awaiting user confirmation."""

    url: str
    filename: str
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    resolved_url: str = ""
    package_name: str = "Grabbed Links"
    size_bytes: int = 0
    engine: str = "http"
    category: str = "other"
    thumbnail: str = ""
    duration: int = 0
    uploader: str = ""
    formats: list[dict[str, Any]] = field(default_factory=list)
    selected_format: str = "best"
    selected: bool = True
    status: str = "ready"  # ready | analyzing | error
    error: str = ""
    supports_range: bool = False
    save_dir: str = ""
    size_by_format: dict[str, int] = field(default_factory=dict)
    size_estimated: bool = False
    bitrate_kbps: int = 0
    fps: int = 0
    is_live: bool = False
    was_live: bool = False
    live_from_start: bool = False
    selected_container: str = "auto"
    selected_codec: str = "auto"
    available_containers: list[dict[str, Any]] = field(default_factory=list)
    available_codecs: list[dict[str, Any]] = field(default_factory=list)
    media_streams: list[dict[str, Any]] = field(default_factory=list)
    audio_streams: list[dict[str, Any]] = field(default_factory=list)
    resolved_format_spec: str = ""
    extra_headers: dict[str, str] = field(default_factory=dict)
    host_key: str = ""
    can_open_browser: bool = False
    speed_tier: str = ""  # debrid | fast | standard | throttled | ""
    route_id: str = "direct"
    route_label: str = ""

    def to_dict(self, *, for_ui: bool = False) -> dict[str, Any]:
        d = asdict(self)
        eff_rid = str(self.route_id or "direct").strip() or "direct"
        d["route_id"] = eff_rid
        d["route_label"] = "" if eff_rid == "direct" else _sanitize_route_label(str(self.route_label or ""))
        if for_ui:
            if str(d.get("resolved_url") or "").startswith("torrent-b64://"):
                d["resolved_url"] = ""
            d["extra_headers"] = {}
            d["media_streams"] = []
            d["audio_streams"] = []
            d["size_by_format"] = {}
            d["resolved_format_spec"] = ""
        return d

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "GrabbedItem":
        raw_headers = data.get("extra_headers") or {}
        return cls(
            id=str(data.get("id") or uuid.uuid4().hex[:12]),
            url=str(data.get("url", "")),
            resolved_url=str(data.get("resolved_url", "")),
            filename=str(data.get("filename", "download")),
            package_name=str(data.get("package_name", "Grabbed Links")),
            size_bytes=_as_int(data.get("size_bytes"), 0),
            engine=str(data.get("engine", "http")),
            category=str(data.get("category", "other")),
            thumbnail=str(data.get("thumbnail", "")),
            duration=_as_int(data.get("duration"), 0),
            uploader=str(data.get("uploader", "")),
            formats=list(data.get("formats") or []),
            selected_format=str(data.get("selected_format", "best")),
            selected=bool(data.get("selected", True)),
            status=str(data.get("status", "ready")),
            error=str(data.get("error", "")),
            supports_range=bool(data.get("supports_range", False)),
            save_dir=str(data.get("save_dir", "")),
            size_by_format={str(k): _as_int(v, 0) for k, v in (data.get("size_by_format") or {}).items()},
            size_estimated=bool(data.get("size_estimated", False)),
            bitrate_kbps=_as_int(data.get("bitrate_kbps"), 0),
            fps=_as_int(data.get("fps"), 0),
            is_live=bool(data.get("is_live", False)),
            was_live=bool(data.get("was_live", False)),
            live_from_start=bool(data.get("live_from_start", False)),
            selected_container=str(data.get("selected_container", "auto") or "auto"),
            selected_codec=str(data.get("selected_codec", "auto") or "auto"),
            available_containers=list(data.get("available_containers") or []),
            available_codecs=list(data.get("available_codecs") or []),
            media_streams=list(data.get("media_streams") or []),
            audio_streams=list(data.get("audio_streams") or []),
            resolved_format_spec=str(data.get("resolved_format_spec", "") or ""),
            extra_headers={str(k): str(v) for k, v in raw_headers.items()} if isinstance(raw_headers, dict) else {},
            host_key=str(data.get("host_key", "") or ""),
            can_open_browser=bool(data.get("can_open_browser", False)),
            speed_tier=str(data.get("speed_tier", "") or ""),
            route_id=(eff_rid := (str(data.get("route_id") or "direct").strip() or "direct")),
            route_label="" if eff_rid == "direct" else _sanitize_route_label(str(data.get("route_label", "") or "")),
        )


@dataclass
class AppSettings:
    """User preferences persisted in SQLite."""

    download_dir: str = field(default_factory=default_download_dir)
    max_concurrent: int = 3
    chunks_per_download: int = 8
    speed_limit_kbps: int = 0  # 0 = unlimited
    theme: str = "dark"  # dark | light
    glow_intensity: str = "vivid"  # none | subtle | vivid | ultra
    card_density: str = "comfortable"  # comfortable | compact
    clipboard_monitor: bool = True
    auto_extract: bool = True
    archive_passwords: list[str] = field(default_factory=list)
    deep_page_scan: bool = True
    auto_start_direct: bool = False
    auto_open_capture: bool = False
    capture_browser: str = "auto"  # auto | chrome | chromium | brave | vivaldi | edge | opera | webkit
    default_quality: str = "best"  # best | 2160p | 1080p | 720p | audio_mp3 | audio_flac
    cookies_browser: str = "none"  # none | file | firefox | chrome | chromium | brave | edge | ...
    cookies_file: str = ""  # path to a Netscape cookies.txt (used when cookies_browser == "file")
    debrid_provider: str = "none"  # none | realdebrid | alldebrid | torbox | debridlink | premiumize
    debrid_api_key: str = ""
    premium_multi_chunk: bool = False
    quota_auto_resume: bool = True
    torrent_engine: str = "auto"  # auto | libtorrent | qbittorrent | transmission | rtorrent | aria2c
    torrent_upload_limit_kbps: int = 0
    torrent_seed_ratio: float = 0.0
    torrent_seed_time_mins: int = 0
    torrent_max_peers: int = 200
    torrent_listen_port: int = 6881
    torrent_enable_dht: bool = True
    torrent_require_encryption: bool = False
    torrent_sequential: bool = False
    show_speed_graph: bool = True
    notifications: bool = True
    language: str = "auto"  # auto | en | de | es | fr | pt | it | ru | pl | tr | ja | zh | ko
    proxy_mode: str = "off"  # off | auto_rotate | always_proxy
    proxy_bypass_debrid: bool = True
    proxy_capture_affinity: bool = True
    proxy_hosts_filter: str = ""
    dual_stack_failover: bool = True
    auto_discover_local_proxies: bool = True
    capture_auto_advance: bool = True
    reconnect_enabled: bool = False
    reconnect_command: str = ""
    reconnect_wait_for_active: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AppSettings":
        defaults = cls()

        def _safe_int(key: str, default: int, lo: int, hi: int | None = None) -> int:
            raw = data.get(key, default)
            if raw is None or raw == "":
                val = default
            else:
                try:
                    fval = float(raw)
                    # Non-finite ("inf"/"nan"/"1e500") values fall back to the default instead of crashing
                    val = int(fval) if math.isfinite(fval) else default
                except (TypeError, ValueError, OverflowError):
                    val = default
            if val < lo:
                val = lo
            if hi is not None and val > hi:
                val = hi
            return val

        def _safe_float(key: str, default: float, lo: float) -> float:
            raw = data.get(key, default)
            if raw is None or raw == "":
                val = default
            else:
                try:
                    val = float(raw)
                except (TypeError, ValueError, OverflowError):
                    val = default
                if not math.isfinite(val):
                    # inf would persist as invalid JSON and seed forever; nan would poison comparisons
                    val = default
            return max(lo, val)

        def _safe_bool(key: str, default: bool) -> bool:
            raw = data.get(key, default)
            if raw is None:
                return default
            if isinstance(raw, bool):
                return raw
            if isinstance(raw, (int, float)):
                return bool(raw)
            if isinstance(raw, str):
                low = raw.strip().lower()
                if low in ("false", "0", "no", "off", ""):
                    return False
                if low in ("true", "1", "yes", "on"):
                    return True
                return default
            return bool(raw)

        raw_pwds = data.get("archive_passwords", defaults.archive_passwords)
        clean_pwds: list[str] = []
        if isinstance(raw_pwds, str):
            raw_iter: list[Any] = raw_pwds.splitlines()
        elif isinstance(raw_pwds, (list, tuple)):
            raw_iter = list(raw_pwds)
        else:
            raw_iter = []
        seen_pwds: set[str] = set()
        for p in raw_iter:
            s = str(p).rstrip("\r\n")
            if s.strip() and s not in seen_pwds:
                seen_pwds.add(s)
                clean_pwds.append(s)

        cb = str(data.get("cookies_browser", defaults.cookies_browser) or defaults.cookies_browser).lower()
        cb_cap = str(data.get("capture_browser", defaults.capture_browser) or defaults.capture_browser).lower()
        dp = str(data.get("debrid_provider", defaults.debrid_provider) or defaults.debrid_provider).lower()
        te = str(data.get("torrent_engine", defaults.torrent_engine) or defaults.torrent_engine).lower()
        lang = str(data.get("language", defaults.language) or defaults.language).strip().lower()
        pm = str(data.get("proxy_mode", defaults.proxy_mode) or defaults.proxy_mode).strip().lower()
        return cls(
            download_dir=str(data.get("download_dir") or defaults.download_dir),
            max_concurrent=_safe_int("max_concurrent", defaults.max_concurrent, 1, 10),
            chunks_per_download=_safe_int("chunks_per_download", defaults.chunks_per_download, 1, 32),
            speed_limit_kbps=_safe_int("speed_limit_kbps", defaults.speed_limit_kbps, 0),
            theme=data.get("theme") if data.get("theme") in ("dark", "light") else defaults.theme,
            glow_intensity=(
                data.get("glow_intensity")
                if data.get("glow_intensity") in ("none", "subtle", "vivid", "ultra")
                else defaults.glow_intensity
            ),
            card_density=(
                data.get("card_density")
                if data.get("card_density") in ("comfortable", "compact")
                else defaults.card_density
            ),
            clipboard_monitor=_safe_bool("clipboard_monitor", defaults.clipboard_monitor),
            auto_extract=_safe_bool("auto_extract", defaults.auto_extract),
            archive_passwords=clean_pwds,
            deep_page_scan=_safe_bool("deep_page_scan", defaults.deep_page_scan),
            auto_start_direct=_safe_bool("auto_start_direct", defaults.auto_start_direct),
            auto_open_capture=_safe_bool("auto_open_capture", defaults.auto_open_capture),
            capture_browser=cb_cap if cb_cap in VALID_CAPTURE_BROWSERS else defaults.capture_browser,
            default_quality=(
                data.get("default_quality")
                if data.get("default_quality")
                in ("best", "2160p", "1440p", "1080p", "720p", "480p", "360p", "audio_mp3", "audio_flac")
                else defaults.default_quality
            ),
            cookies_browser=cb if cb in VALID_COOKIES_BROWSERS else defaults.cookies_browser,
            cookies_file=str(data.get("cookies_file", defaults.cookies_file) or ""),
            debrid_provider=dp if dp in VALID_DEBRID_PROVIDERS else defaults.debrid_provider,
            debrid_api_key=str(data.get("debrid_api_key", defaults.debrid_api_key) or "").strip(),
            premium_multi_chunk=_safe_bool("premium_multi_chunk", defaults.premium_multi_chunk),
            quota_auto_resume=_safe_bool("quota_auto_resume", defaults.quota_auto_resume),
            torrent_engine=te if te in VALID_TORRENT_ENGINES else defaults.torrent_engine,
            torrent_upload_limit_kbps=_safe_int("torrent_upload_limit_kbps", defaults.torrent_upload_limit_kbps, 0),
            torrent_seed_ratio=_safe_float("torrent_seed_ratio", defaults.torrent_seed_ratio, 0.0),
            torrent_seed_time_mins=_safe_int("torrent_seed_time_mins", defaults.torrent_seed_time_mins, 0),
            torrent_max_peers=_safe_int("torrent_max_peers", defaults.torrent_max_peers, 10, 500),
            torrent_listen_port=_safe_int("torrent_listen_port", defaults.torrent_listen_port, 1024, 65535),
            torrent_enable_dht=_safe_bool("torrent_enable_dht", defaults.torrent_enable_dht),
            torrent_require_encryption=_safe_bool("torrent_require_encryption", defaults.torrent_require_encryption),
            torrent_sequential=_safe_bool("torrent_sequential", defaults.torrent_sequential),
            show_speed_graph=_safe_bool("show_speed_graph", defaults.show_speed_graph),
            notifications=_safe_bool("notifications", defaults.notifications),
            language=lang if lang in VALID_LANGUAGES else defaults.language,
            proxy_mode=pm if pm in VALID_PROXY_MODES else defaults.proxy_mode,
            proxy_bypass_debrid=_safe_bool("proxy_bypass_debrid", defaults.proxy_bypass_debrid),
            proxy_capture_affinity=_safe_bool("proxy_capture_affinity", defaults.proxy_capture_affinity),
            proxy_hosts_filter=str(data.get("proxy_hosts_filter", defaults.proxy_hosts_filter) or "").strip(),
            dual_stack_failover=_safe_bool("dual_stack_failover", defaults.dual_stack_failover),
            auto_discover_local_proxies=_safe_bool(
                "auto_discover_local_proxies",
                defaults.auto_discover_local_proxies,
            ),
            capture_auto_advance=_safe_bool("capture_auto_advance", defaults.capture_auto_advance),
            reconnect_enabled=_safe_bool("reconnect_enabled", defaults.reconnect_enabled),
            reconnect_command=str(data.get("reconnect_command", defaults.reconnect_command) or "").strip(),
            reconnect_wait_for_active=_safe_bool("reconnect_wait_for_active", defaults.reconnect_wait_for_active),
        )
