# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Modular HTTP/MEGA/BitTorrent/FTP/Data-URI/yt-dlp download engine package."""

from __future__ import annotations

from .chunk_coordinator import ChunkPoolCoordinator, _try_bisect_straggler
from .constants import (
    CHUNK_THRESHOLD_BYTES,
    COALESCE_WRITE_BYTES,
    DEBRID_CDN_HINTS,
    DYNAMIC_SPLIT_MIN_BYTES,
    HOST_CAP_TTL_SECONDS,
    HTTP_SLICE_BASE,
    HTTP_SLICE_MAX,
    HTTP_SLICE_MID,
    HTTP_SLICE_THROTTLED,
    MAX_CHUNK_RETRIES,
    MAX_CHUNKS_PER_DOWNLOAD,
    MAX_ROUTE_FAILOVER_HOPS,
    QUOTA_FLUSH_BYTES,
    RECONNECT_MIN_INTERVAL_SECONDS,
    SINGLE_CONNECTION_HOSTS,
    _DownshiftToSingleStream,
    _HtmlResponseError,
    _KNOWN_MEDIA_EXTS,
    _PermanentHttpError,
    _QuotaCooldownError,
    _host_matches_token,
    _sanitize_torrent_root_name,
    _scrub_cookie_header,
)
from .limiter import SpeedMeter, TokenBucketLimiter
from .manager import DownloadManager

__all__ = [
    "CHUNK_THRESHOLD_BYTES",
    "COALESCE_WRITE_BYTES",
    "ChunkPoolCoordinator",
    "DEBRID_CDN_HINTS",
    "DYNAMIC_SPLIT_MIN_BYTES",
    "DownloadManager",
    "HOST_CAP_TTL_SECONDS",
    "HTTP_SLICE_BASE",
    "HTTP_SLICE_MAX",
    "HTTP_SLICE_MID",
    "HTTP_SLICE_THROTTLED",
    "MAX_CHUNKS_PER_DOWNLOAD",
    "MAX_CHUNK_RETRIES",
    "MAX_ROUTE_FAILOVER_HOPS",
    "QUOTA_FLUSH_BYTES",
    "RECONNECT_MIN_INTERVAL_SECONDS",
    "SINGLE_CONNECTION_HOSTS",
    "SpeedMeter",
    "TokenBucketLimiter",
    "_DownshiftToSingleStream",
    "_HtmlResponseError",
    "_KNOWN_MEDIA_EXTS",
    "_PermanentHttpError",
    "_QuotaCooldownError",
    "_host_matches_token",
    "_sanitize_torrent_root_name",
    "_scrub_cookie_header",
    "_try_bisect_straggler",
]
