# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Core HTTP/transfer tuning constants, host-matching predicates, and engine control-flow exceptions."""

from __future__ import annotations

import os
import re

from ..net_utils import sanitize_filename

CHUNK_THRESHOLD_BYTES = 1024 * 1024  # 1 MiB
QUOTA_FLUSH_BYTES = 32 * 1024 * 1024  # 32 MiB (also flushed every 5s and on pause/complete)
COALESCE_WRITE_BYTES = 256 * 1024  # 256 KiB baseline coalesced writes
HTTP_SLICE_THROTTLED = 64 * 1024  # 64 KiB responsive slices under speed limit
HTTP_SLICE_BASE = 256 * 1024  # 256 KiB initial high-throughput slice
HTTP_SLICE_MID = 512 * 1024  # 512 KiB mid-scale slice (>= 2 MiB)
HTTP_SLICE_MAX = 1024 * 1024  # 1 MiB peak slice (>= 16 MiB)
MAX_CHUNKS_PER_DOWNLOAD = 32  # 32-chunk high-BDP upper bound
DYNAMIC_SPLIT_MIN_BYTES = 4 * 1024 * 1024  # 4 MiB min remaining chunk size for end-game straggler bisection
MAX_CHUNK_RETRIES = 3
MAX_ROUTE_FAILOVER_HOPS = 8
RECONNECT_MIN_INTERVAL_SECONDS = 60.0
HOST_CAP_TTL_SECONDS = 900.0  # 15 min TTL for runtime per-host concurrency caps

_KNOWN_MEDIA_EXTS = (
    ".mp4", ".mkv", ".webm", ".mp3", ".flac", ".m4a",
    ".opus", ".ogg", ".wav", ".ts", ".mov", ".avi", ".flv",
)

SINGLE_CONNECTION_HOSTS: frozenset[str] = frozenset({
    "rapidgator",
    "rg.to",
    "nitroflare",
})

DEBRID_CDN_HINTS: tuple[str, ...] = (
    "real-debrid",
    "rdeb.io",
    "alldebrid",
    "debrid.it",
    "torbox",
    "tb-cdn",
    "debrid-link",
    "debrid.link",
    "premiumize",
    "energycdn",
)


def _scrub_cookie_header(headers: dict[str, str] | None) -> dict[str, str]:
    """Return a copy of headers with sensitive Cookie/Authorization entries removed."""
    if not headers:
        return {}
    return {
        k: v
        for k, v in headers.items()
        if k.lower() not in ("cookie", "authorization")
    }


def _sanitize_torrent_root_name(name: str) -> str:
    """Preserve valid Linux characters on POSIX while sanitizing NTFS names on Windows."""
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", "", str(name or "")).strip()
    cleaned = cleaned.split("/")[-1].split("\\")[-1].strip()
    if cleaned in ("", ".", ".."):
        return ""
    if os.name == "nt":
        return sanitize_filename(cleaned, "", unquote_name=False)
    return cleaned


def _host_matches_token(dom: str, token: str) -> bool:
    """Match a host token on exact domain/subdomain or full DNS label boundaries."""
    d = (dom or "").lower().strip(".")
    t = (token or "").lower().strip(".")
    if not d or not t:
        return False
    if "." in t:
        return d == t or d.endswith(f".{t}")
    labels = d.split(".")
    return any(lbl == t or lbl.startswith(f"{t}-") or lbl.endswith(f"-{t}") for lbl in labels)


class _QuotaCooldownError(Exception):
    """Signals that a file host reported a quota/rate-limit cooldown."""

    def __init__(self, wait_seconds: int, host_key: str, message: str, exact: bool = True) -> None:
        super().__init__(message)
        self.wait_seconds = max(5, int(wait_seconds))
        self.host_key = host_key
        self.exact = exact


class _HtmlResponseError(RuntimeError):
    """Signals that a filehost transfer unexpectedly returned an HTML webpage instead of the file."""


class _PermanentHttpError(RuntimeError):
    """Signals a permanent HTTP client error (e.g. 404/410/403) that should fail immediately without retrying."""


class _DownshiftToSingleStream(Exception):
    """Signals that multi-chunk download hit strict server concurrency limits and should retry as 1 connection."""
