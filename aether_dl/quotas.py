# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Per-host rolling download quota ledger and exact cooldown reset tracker."""

from __future__ import annotations

import threading
import time
from typing import Any
from urllib.parse import urlparse

from .database import Database

# Catalog of file hosts that enforce download caps, rate limits, or cooldowns.
# soft_limit_bytes is informational only (0 = cooldown/rate-limit host rather than byte cap).
QUOTA_HOSTS: dict[str, dict[str, Any]] = {
    "mega": {
        "label": "MEGA",
        "window_seconds": 6 * 3600,
        "soft_limit_bytes": 5 * 1024 * 1024 * 1024,
        "note": "Free IP window (~5 GB / ~6h). Exact reset timer arrives when limit trips (HTTP 509).",
    },
    "pixeldrain": {
        "label": "Pixeldrain",
        "window_seconds": 24 * 3600,
        "soft_limit_bytes": 6 * 1024 * 1024 * 1024,
        "note": "Rolling 24h IP cap (~6 GB free before speed throttling / HTTP 429).",
    },
    "1fichier": {
        "label": "1Fichier",
        "window_seconds": 3600,
        "soft_limit_bytes": 0,
        "note": "Cooldown timer between free downloads on the same IP.",
    },
    "gdrive": {
        "label": "Google Drive",
        "window_seconds": 24 * 3600,
        "soft_limit_bytes": 0,
        "note": "24h global download cap on heavily mirrored shared files.",
    },
    "gofile": {
        "label": "GoFile",
        "window_seconds": 24 * 3600,
        "soft_limit_bytes": 0,
        "note": "Concurrent/burst rate limiting during peak server load (HTTP 429).",
    },
    "krakenfiles": {
        "label": "Krakenfiles",
        "window_seconds": 24 * 3600,
        "soft_limit_bytes": 0,
        "note": "Free IP download rate & token cooldown gating.",
    },
    "buzzheavier": {
        "label": "Buzzheavier",
        "window_seconds": 24 * 3600,
        "soft_limit_bytes": 0,
        "note": "Short-lived download tokens & burst IP rate limits.",
    },
    "mediafire": {
        "label": "MediaFire",
        "window_seconds": 24 * 3600,
        "soft_limit_bytes": 0,
        "note": "Rate limiting / CAPTCHA challenge on rapid automated bursts.",
    },
    "yandex": {
        "label": "Yandex Disk",
        "window_seconds": 24 * 3600,
        "soft_limit_bytes": 0,
        "note": "Public link daily download traffic limit when heavily shared.",
    },
    "pcloud": {
        "label": "pCloud",
        "window_seconds": 24 * 3600,
        "soft_limit_bytes": 0,
        "note": "Owner public-link monthly/daily bandwidth ceiling.",
    },
    "workupload": {
        "label": "Workupload",
        "window_seconds": 3600,
        "soft_limit_bytes": 0,
        "note": "Human-verification gate / rate limits under high IP activity.",
    },
    "rapidgator": {
        "label": "Rapidgator",
        "window_seconds": 7200,
        "soft_limit_bytes": 0,
        "note": "Free tier enforces cooldown timer, single connection, and one-time download links.",
    },
    "sendcm": {
        "label": "Send.cm / Send.now",
        "window_seconds": 24 * 3600,
        "soft_limit_bytes": 0,
        "note": "Free download cooldown timers and IP concurrency caps.",
    },
    "datanodes": {
        "label": "DataNodes",
        "window_seconds": 24 * 3600,
        "soft_limit_bytes": 0,
        "note": "Free download timer & daily host rate limits.",
    },
    "swisstransfer": {
        "label": "SwissTransfer",
        "window_seconds": 24 * 3600,
        "soft_limit_bytes": 0,
        "note": "Per-link download count and burst limits.",
    },
    "dropbox": {
        "label": "Dropbox",
        "window_seconds": 24 * 3600,
        "soft_limit_bytes": 20 * 1024 * 1024 * 1024,
        "note": "20 GB/day basic shared-link bandwidth cap before temporary ban (HTTP 429).",
    },
    "box": {
        "label": "Box",
        "window_seconds": 24 * 3600,
        "soft_limit_bytes": 10 * 1024 * 1024 * 1024,
        "note": "Shared link daily bandwidth limit on free accounts.",
    },
}

_HOST_DOMAIN_MAP: tuple[tuple[tuple[str, ...], str], ...] = (
    (("mega.nz", "mega.co.nz"), "mega"),
    (("pixeldrain.com",), "pixeldrain"),
    (("1fichier.com",), "1fichier"),
    (("drive.google.com", "docs.google.com", "drive.usercontent.google.com"), "gdrive"),
    (("gofile.io",), "gofile"),
    (("krakenfiles.com",), "krakenfiles"),
    (("buzzheavier.com",), "buzzheavier"),
    (("mediafire.com",), "mediafire"),
    (("disk.yandex.com", "disk.yandex.ru", "yadi.sk"), "yandex"),
    (("pcloud.link", "my.pcloud.com", "pcloud.com"), "pcloud"),
    (("workupload.com",), "workupload"),
    (("rapidgator.net", "rg.to"), "rapidgator"),
    (("send.cm", "send.now"), "sendcm"),
    (("datanodes.to",), "datanodes"),
    (("swisstransfer.com",), "swisstransfer"),
    (("dropbox.com", "dropboxusercontent.com"), "dropbox"),
    (("box.com", "boxcloud.com"), "box"),
)


def host_key_from_url(url: str) -> str:
    """Map a URL to its canonical quota host key, or '' if unmetered."""
    host = (urlparse(url).hostname or "").lower()
    if not host:
        return ""
    for domains, key in _HOST_DOMAIN_MAP:
        if any(host == dom or host.endswith(f".{dom}") for dom in domains):
            return key
    return ""


class QuotaTracker:
    """Tracks rolling local bytes transferred and exact server cooldown reset times."""

    def __init__(self, db: Database) -> None:
        self.db = db
        self._cache_lock = threading.Lock()
        self._cache_ts: float = 0.0
        self._cache_gen: int = 0
        self._cached_cooldowns: dict[str, dict[str, Any]] = {}
        self._cached_usage: dict[str, int] = {}
        self._cached_snapshot_gen: int = -1
        self._cached_snapshot_ts: float = 0.0
        self._cached_snapshot: dict[str, Any] | None = None

    def _invalidate_cache(self) -> None:
        with self._cache_lock:
            self._cache_ts = 0.0
            self._cache_gen += 1
            self._cached_snapshot = None

    def _load_cached_state(self) -> tuple[dict[str, dict[str, Any]], dict[str, int], int]:
        now_mono = time.monotonic()
        with self._cache_lock:
            if self._cache_ts > 0.0 and (now_mono - self._cache_ts) < 5.0:
                return dict(self._cached_cooldowns), dict(self._cached_usage), self._cache_gen
            read_gen = self._cache_gen
        cooldowns = self.db.get_all_host_cooldowns()
        all_keys: list[str] = list(QUOTA_HOSTS.keys())
        for ck in cooldowns:
            if ck not in QUOTA_HOSTS:
                all_keys.append(ck)
        windows = {
            hkey: int(QUOTA_HOSTS.get(hkey, {}).get("window_seconds", 24 * 3600))
            for hkey in all_keys
        }
        usage = self.db.get_rolling_quota_totals(windows)
        with self._cache_lock:
            if self._cache_gen == read_gen:
                self._cached_cooldowns = dict(cooldowns)
                self._cached_usage = dict(usage)
                self._cache_ts = time.monotonic()
        return cooldowns, usage, read_gen

    def get_active_cooldown(self, host_key: str) -> float:
        """Return reset_at timestamp if host_key is currently in cooldown, else 0.0."""
        if not host_key:
            return 0.0
        cooldowns, _, _ = self._load_cached_state()
        cd = cooldowns.get(host_key)
        if not cd:
            return 0.0
        reset_at = float(cd.get("reset_at") or 0.0)
        return reset_at if reset_at > time.time() else 0.0

    def record_transfer(self, host_key: str, byte_count: int) -> None:
        if host_key in QUOTA_HOSTS and byte_count > 0:
            with self._cache_lock:
                pre_ts = self._cache_ts
                self._cache_gen += 1
                self._cached_snapshot = None
            self.db.record_quota_bytes(host_key, byte_count)
            with self._cache_lock:
                self._cache_gen += 1
                self._cached_snapshot = None
                if pre_ts > 0.0 and self._cache_ts == pre_ts:
                    self._cached_usage[host_key] = int(self._cached_usage.get(host_key, 0)) + int(byte_count)
                else:
                    self._cache_ts = 0.0

    def set_cooldown(
        self,
        host_key: str,
        wait_seconds: int,
        reason: str = "",
        exact: bool = True,
    ) -> float:
        wait = max(5, int(wait_seconds))
        reset_at = time.time() + wait
        if host_key:
            self.db.set_host_cooldown(host_key, reset_at, reason, exact=exact)
            self._invalidate_cache()
        return reset_at

    def clear_cooldown(self, host_key: str) -> None:
        if host_key:
            self.db.clear_host_cooldown(host_key)
            self._invalidate_cache()

    def reset_usage(self, host_key: str) -> None:
        if host_key:
            self.db.reset_host_quota_bytes(host_key)
            self._invalidate_cache()

    def get_snapshot(self) -> dict[str, Any]:
        """Return transparent per-host quota usage (this device) and exact reset countdowns."""
        now_mono = time.monotonic()
        with self._cache_lock:
            if (
                self._cached_snapshot is not None
                and self._cache_ts > 0.0
                and (now_mono - self._cache_ts) < 5.0
                and self._cached_snapshot_gen == self._cache_gen
                and (
                    self._cached_snapshot.get("active_cooldowns", 0) == 0
                    or (now_mono - self._cached_snapshot_ts) < 0.85
                )
            ):
                return self._cached_snapshot

        now = time.time()
        cooldowns, usage_map, snap_gen = self._load_cached_state()
        all_keys: list[str] = list(QUOTA_HOSTS.keys())
        for ck in cooldowns:
            if ck not in QUOTA_HOSTS:
                all_keys.append(ck)

        hosts_out: list[dict[str, Any]] = []
        active_cooldowns = 0
        next_reset_at = 0.0

        for hkey in all_keys:
            meta = QUOTA_HOSTS.get(
                hkey,
                {
                    "label": hkey.capitalize(),
                    "window_seconds": 24 * 3600,
                    "soft_limit_bytes": 0,
                    "note": "Server-reported rate limit / cooldown timer.",
                },
            )
            used = int(usage_map.get(hkey, 0))
            cd = cooldowns.get(hkey)
            reset_at = float(cd["reset_at"]) if cd else 0.0
            remaining = max(0, int(round(reset_at - now))) if reset_at > now else 0
            if remaining > 0:
                active_cooldowns += 1
                if next_reset_at == 0.0 or reset_at < next_reset_at:
                    next_reset_at = reset_at

            soft = int(meta["soft_limit_bytes"])
            pct = min(100.0, (used / soft) * 100.0) if soft > 0 else 0.0
            if remaining > 0 and pct < 100.0 and soft > 0:
                pct = 100.0

            hosts_out.append(
                {
                    "host": hkey,
                    "label": meta["label"],
                    "used_bytes": used,
                    "window_seconds": int(meta["window_seconds"]),
                    "soft_limit_bytes": soft,
                    "percent_used": round(pct, 1),
                    "reset_at": reset_at if remaining > 0 else 0.0,
                    "remaining_seconds": remaining,
                    "exact_reset": bool(cd["exact"]) if cd else False,
                    "reason": str(cd["reason"]) if cd else "",
                    "note": meta["note"],
                    "usage_scope": "Est. this device",
                }
            )

        hosts_out.sort(
            key=lambda h: (
                0 if h["remaining_seconds"] > 0 else (1 if h["used_bytes"] > 0 else 2),
                -int(h["used_bytes"]),
                str(h["label"]).lower(),
            )
        )

        result = {
            "hosts": hosts_out,
            "active_cooldowns": active_cooldowns,
            "next_reset_seconds": max(0, int(round(next_reset_at - now))) if next_reset_at > now else 0,
        }
        with self._cache_lock:
            if self._cache_gen == snap_gen and self._cache_ts > 0.0:
                self._cached_snapshot = result
                self._cached_snapshot_gen = snap_gen
                self._cached_snapshot_ts = time.monotonic()
        return result
