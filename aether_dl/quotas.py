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
        "quota_scope": "ip",
        "note": "Free IP window (~5 GB / ~6h). Exact reset timer arrives when limit trips (HTTP 509).",
    },
    "pixeldrain": {
        "label": "Pixeldrain",
        "window_seconds": 24 * 3600,
        "soft_limit_bytes": 6 * 1024 * 1024 * 1024,
        "quota_scope": "ip",
        "note": "Rolling 24h IP cap (~6 GB free before speed throttling / HTTP 429).",
    },
    "1fichier": {
        "label": "1Fichier",
        "window_seconds": 3600,
        "soft_limit_bytes": 0,
        "quota_scope": "ip",
        "note": "Cooldown timer between free downloads on the same IP.",
    },
    "gdrive": {
        "label": "Google Drive",
        "window_seconds": 24 * 3600,
        "soft_limit_bytes": 0,
        "quota_scope": "global",
        "note": "24h global download cap on heavily mirrored shared files.",
    },
    "gofile": {
        "label": "GoFile",
        "window_seconds": 24 * 3600,
        "soft_limit_bytes": 0,
        "quota_scope": "ip",
        "note": "Concurrent/burst rate limiting during peak server load (HTTP 429).",
    },
    "krakenfiles": {
        "label": "Krakenfiles",
        "window_seconds": 24 * 3600,
        "soft_limit_bytes": 0,
        "quota_scope": "ip",
        "note": "Free IP download rate & token cooldown gating.",
    },
    "buzzheavier": {
        "label": "Buzzheavier",
        "window_seconds": 24 * 3600,
        "soft_limit_bytes": 0,
        "quota_scope": "ip",
        "note": "Short-lived download tokens & burst IP rate limits.",
    },
    "mediafire": {
        "label": "MediaFire",
        "window_seconds": 24 * 3600,
        "soft_limit_bytes": 0,
        "quota_scope": "ip",
        "note": "Rate limiting / CAPTCHA challenge on rapid automated bursts.",
    },
    "yandex": {
        "label": "Yandex Disk",
        "window_seconds": 24 * 3600,
        "soft_limit_bytes": 0,
        "quota_scope": "global",
        "note": "Public link daily download traffic limit when heavily shared.",
    },
    "pcloud": {
        "label": "pCloud",
        "window_seconds": 24 * 3600,
        "soft_limit_bytes": 0,
        "quota_scope": "global",
        "note": "Owner public-link monthly/daily bandwidth ceiling.",
    },
    "workupload": {
        "label": "Workupload",
        "window_seconds": 3600,
        "soft_limit_bytes": 0,
        "quota_scope": "ip",
        "note": "Human-verification gate / rate limits under high IP activity.",
    },
    "rapidgator": {
        "label": "Rapidgator",
        "window_seconds": 7200,
        "soft_limit_bytes": 0,
        "quota_scope": "ip",
        "note": "Free tier enforces cooldown timer, single connection, and one-time download links.",
    },
    "sendcm": {
        "label": "Send.cm / Send.now",
        "window_seconds": 24 * 3600,
        "soft_limit_bytes": 0,
        "quota_scope": "ip",
        "note": "Free download cooldown timers and IP concurrency caps.",
    },
    "datanodes": {
        "label": "DataNodes",
        "window_seconds": 24 * 3600,
        "soft_limit_bytes": 0,
        "quota_scope": "ip",
        "note": "Free download timer & daily host rate limits.",
    },
    "swisstransfer": {
        "label": "SwissTransfer",
        "window_seconds": 24 * 3600,
        "soft_limit_bytes": 0,
        "quota_scope": "global",
        "note": "Per-link download count and burst limits.",
    },
    "dropbox": {
        "label": "Dropbox",
        "window_seconds": 24 * 3600,
        "soft_limit_bytes": 20 * 1024 * 1024 * 1024,
        "quota_scope": "global",
        "note": "20 GB/day basic shared-link bandwidth cap before temporary ban (HTTP 429).",
    },
    "box": {
        "label": "Box",
        "window_seconds": 24 * 3600,
        "soft_limit_bytes": 10 * 1024 * 1024 * 1024,
        "quota_scope": "global",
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
    (("buzzheavier.com", "bzzhr.co"), "buzzheavier"),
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
    (("fileq.net",), "fileq"),
    (("katfile.com", "katfile.cloud", "katfile.biz", "katfile.cc", "katfile.online"), "katfile"),
    (("ddownload.com", "ddl.to"), "ddownload"),
    (("nitroflare.com",), "nitroflare"),
    (("turbobit.net",), "turbobit"),
    (("hitfile.net",), "hitfile"),
    (("k2s.cc", "keep2share.cc"), "keep2share"),
    (("fikper.com",), "fikper"),
    (("uploady.io",), "uploady"),
    (("clicknupload.click", "clicknupload.space", "clicknupload.vip"), "clicknupload"),
    (("dailyuploads.net",), "dailyuploads"),
    (("usersdrive.com",), "usersdrive"),
    (("drop.download",), "dropdownload"),
    (("filedot.to",), "filedot"),
    (("hexupload.net",), "hexupload"),
    (("megaup.net",), "megaup"),
    (("uploadgig.com",), "uploadgig"),
    (("filefactory.com",), "filefactory"),
    (("mexashare.com",), "mexashare"),
    (("rapidrar.com",), "rapidrar"),
    (("alfafile.net",), "alfafile"),
    (("douploads.net",), "douploads"),
)


def host_key_from_url(url: str) -> str:
    """Map a URL to its canonical quota host key, or '' if unmetered."""
    try:
        host = (urlparse(str(url or "")).hostname or "").lower()
    except ValueError:
        return ""
    if not host:
        return ""
    for domains, key in _HOST_DOMAIN_MAP:
        if any(host == dom or host.endswith(f".{dom}") for dom in domains):
            return key
    return ""


def is_ip_scoped_quota_host(host_key: str, url: str = "") -> bool:
    """Return False for global/per-link cap hosts; True for IP-scoped quota hosts and other file host URLs."""
    hk = (host_key or "").strip().lower()
    if hk and hk not in QUOTA_HOSTS:
        mapped = host_key_from_url(hk if "://" in hk else f"https://{hk}/")
        if mapped:
            hk = mapped
    if hk not in QUOTA_HOSTS and url:
        hk = host_key_from_url(url) or hk
    meta = QUOTA_HOSTS.get(hk)
    if meta is not None:
        return str(meta.get("quota_scope", "ip")) != "global"
    return True


class QuotaTracker:
    """Tracks rolling local bytes transferred and exact server cooldown reset times."""

    def __init__(self, db: Database) -> None:
        self.db = db
        self._cache_lock = threading.Lock()
        self._cache_ts: float = 0.0
        self._cache_gen: int = 0
        self._cached_cooldowns: dict[str, dict[str, Any]] = {}
        self._cached_route_cooldowns: dict[tuple[str, str], dict[str, Any]] = {}
        self._cached_usage: dict[str, int] = {}
        self._cached_snapshot_gen: int = -1
        self._cached_snapshot_ts: float = 0.0
        self._cached_snapshot: dict[str, Any] | None = None

    def _invalidate_cache(self) -> None:
        with self._cache_lock:
            self._cache_ts = 0.0
            self._cache_gen += 1
            self._cached_snapshot = None

    def _load_cached_state_with_routes(
        self,
    ) -> tuple[dict[str, dict[str, Any]], dict[tuple[str, str], dict[str, Any]], dict[str, int], int]:
        now_mono = time.monotonic()
        with self._cache_lock:
            if self._cache_ts > 0.0 and (now_mono - self._cache_ts) < 5.0:
                return (
                    dict(self._cached_cooldowns),
                    dict(self._cached_route_cooldowns),
                    dict(self._cached_usage),
                    self._cache_gen,
                )
            read_gen = self._cache_gen

        route_map: dict[tuple[str, str], dict[str, Any]] = {}
        cooldowns: dict[str, dict[str, Any]] = {}
        if hasattr(self.db, "get_all_host_route_cooldowns"):
            route_rows = self.db.get_all_host_route_cooldowns()
            for r in route_rows:
                hk = str(r["host_key"])
                rid = str(r["route_id"] or "direct").strip() or "direct"
                entry = {
                    "host_key": hk,
                    "route_id": rid,
                    "reset_at": float(r["reset_at"]),
                    "reason": str(r.get("reason") or ""),
                    "exact": bool(r.get("exact", True)),
                }
                route_map[(hk, rid)] = entry
                if hk not in cooldowns or rid == "direct":
                    cooldowns[hk] = {
                        "reset_at": entry["reset_at"],
                        "reason": entry["reason"],
                        "exact": entry["exact"],
                    }
        else:
            raw_cd = self.db.get_all_host_cooldowns()
            for hk, cd in raw_cd.items():
                entry = {
                    "host_key": str(hk),
                    "route_id": "direct",
                    "reset_at": float(cd["reset_at"]),
                    "reason": str(cd.get("reason") or ""),
                    "exact": bool(cd.get("exact", True)),
                }
                route_map[(str(hk), "direct")] = entry
                cooldowns[str(hk)] = dict(cd)

        all_keys: list[str] = list(QUOTA_HOSTS.keys())
        for ck in cooldowns:
            if ck not in all_keys:
                all_keys.append(ck)
        windows = {
            hkey: int(QUOTA_HOSTS.get(hkey, {}).get("window_seconds", 24 * 3600))
            for hkey in all_keys
        }
        usage = self.db.get_rolling_quota_totals(windows)
        with self._cache_lock:
            if self._cache_gen == read_gen:
                self._cached_cooldowns = dict(cooldowns)
                self._cached_route_cooldowns = dict(route_map)
                self._cached_usage = dict(usage)
                self._cache_ts = time.monotonic()
        return cooldowns, route_map, usage, read_gen

    def _load_cached_state(self) -> tuple[dict[str, dict[str, Any]], dict[str, int], int]:
        cooldowns, _route_map, usage, read_gen = self._load_cached_state_with_routes()
        return cooldowns, usage, read_gen

    def get_active_cooldown(self, host_key: str, route_id: str = "direct") -> float:
        """Return reset_at timestamp if (host_key, route_id) is currently in cooldown, else 0.0."""
        if not host_key:
            return 0.0
        rk = str(route_id or "direct").strip() or "direct"
        _, route_map, _, _ = self._load_cached_state_with_routes()
        cd = route_map.get((host_key, rk))
        if not cd:
            return 0.0
        reset_at = float(cd.get("reset_at") or 0.0)
        return reset_at if reset_at > time.time() else 0.0

    def get_earliest_cooldown(self, host_key: str, route_ids: list[str]) -> float:
        """Return 0.0 if any candidate route in route_ids is free now; else the earliest active reset_at."""
        if not host_key or not route_ids:
            return 0.0
        now = time.time()
        _, route_map, _, _ = self._load_cached_state_with_routes()
        resets: list[float] = []
        seen: set[str] = set()
        for raw_rid in route_ids:
            rk = str(raw_rid or "direct").strip() or "direct"
            if rk in seen:
                continue
            seen.add(rk)
            cd = route_map.get((host_key, rk))
            reset_at = float(cd.get("reset_at") or 0.0) if cd else 0.0
            if reset_at <= now:
                return 0.0
            resets.append(reset_at)
        return min(resets) if resets else 0.0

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
        wait_seconds: int | float,
        reason: str = "",
        exact: bool = True,
        route_id: str = "direct",
    ) -> float:
        try:
            raw_wait = int(wait_seconds)
        except (TypeError, ValueError):
            raw_wait = 1800
        wait = max(5, min(30 * 86400, raw_wait))
        reset_at = time.time() + wait
        rk = str(route_id or "direct").strip() or "direct"
        if host_key:
            self.db.set_host_cooldown(host_key, reset_at, reason, exact=exact, route_id=rk)
            self._invalidate_cache()
        return reset_at

    def clear_cooldown(self, host_key: str, route_id: str | None = None) -> None:
        if host_key:
            self.db.clear_host_cooldown(host_key, route_id=route_id)
            self._invalidate_cache()

    def clear_route_cooldowns(self, route_id: str | None = None) -> None:
        if hasattr(self.db, "clear_route_cooldowns"):
            self.db.clear_route_cooldowns(route_id=route_id)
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
        cooldowns, route_map, usage_map, snap_gen = self._load_cached_state_with_routes()
        by_host_routes: dict[str, list[dict[str, Any]]] = {}
        for (hk, rid), rc in route_map.items():
            rem_rc = max(0, int(round(float(rc["reset_at"]) - now))) if float(rc["reset_at"]) > now else 0
            if rem_rc > 0:
                by_host_routes.setdefault(hk, []).append(
                    {
                        "route_id": rid,
                        "reset_at": float(rc["reset_at"]),
                        "remaining_seconds": rem_rc,
                        "exact_reset": bool(rc["exact"]),
                        "exact": bool(rc["exact"]),
                        "reason": str(rc["reason"] or ""),
                    }
                )
        for rlist in by_host_routes.values():
            rlist.sort(key=lambda item: (0 if item["route_id"] == "direct" else 1, float(item["reset_at"])))

        all_keys: list[str] = list(QUOTA_HOSTS.keys())
        for ck in cooldowns:
            if ck not in all_keys:
                all_keys.append(ck)
        for ck in by_host_routes:
            if ck not in all_keys:
                all_keys.append(ck)

        hosts_out: list[dict[str, Any]] = []
        active_cooldowns = 0
        active_route_cooldowns = 0
        next_reset_at = 0.0

        for hkey in all_keys:
            meta = QUOTA_HOSTS.get(
                hkey,
                {
                    "label": hkey.capitalize(),
                    "window_seconds": 24 * 3600,
                    "soft_limit_bytes": 0,
                    "quota_scope": "ip",
                    "note": "Server-reported rate limit / cooldown timer.",
                },
            )
            used = int(usage_map.get(hkey, 0))
            route_cds = by_host_routes.get(hkey, [])
            cd = cooldowns.get(hkey)
            if (cd is None or float(cd.get("reset_at") or 0.0) <= now) and route_cds:
                cd = {
                    "reset_at": route_cds[0]["reset_at"],
                    "exact": route_cds[0]["exact"],
                    "reason": route_cds[0]["reason"],
                }
            reset_at = float(cd["reset_at"]) if cd else 0.0
            remaining = max(0, int(round(reset_at - now))) if reset_at > now else 0
            if remaining > 0:
                active_cooldowns += 1
                earliest_host_reset = min((float(rc["reset_at"]) for rc in route_cds), default=reset_at)
                if next_reset_at == 0.0 or earliest_host_reset < next_reset_at:
                    next_reset_at = earliest_host_reset

            soft = int(meta["soft_limit_bytes"])
            pct = min(100.0, (used / soft) * 100.0) if soft > 0 else 0.0
            if remaining > 0 and pct < 100.0 and soft > 0:
                pct = 100.0

            direct_route_ids = ("direct", "direct_ipv4", "direct_ipv6")
            direct_rcs = [rc for rc in route_cds if rc["route_id"] in direct_route_ids]
            direct_rc = next((rc for rc in direct_rcs if rc["route_id"] == "direct"), None)
            if direct_rc is not None:
                direct_reset = float(direct_rc["reset_at"])
                direct_rem = int(direct_rc["remaining_seconds"])
            elif direct_rcs:
                earliest_drc = min(direct_rcs, key=lambda rc: float(rc["reset_at"]))
                direct_reset = float(earliest_drc["reset_at"])
                direct_rem = int(earliest_drc["remaining_seconds"])
            elif not route_cds and remaining > 0:
                # Legacy DB without per-route rows: host-level cooldown IS the direct route
                direct_reset = reset_at
                direct_rem = remaining
            else:
                direct_reset = 0.0
                direct_rem = 0
            direct_families_cooling = [str(rc["route_id"]) for rc in direct_rcs]
            circuit_bases = {
                str(rc["route_id"]).split("#", 1)[0]
                for rc in route_cds
                if "#" in str(rc["route_id"])
            }
            proxy_cooling = sum(
                1
                for rc in route_cds
                if rc["route_id"] not in direct_route_ids
                and ("#" in str(rc["route_id"]) or str(rc["route_id"]) not in circuit_bases)
            )
            direct_family_cooling = sum(1 for rc in route_cds if rc["route_id"] in direct_route_ids)
            if direct_family_cooling == 0 and not route_cds and remaining > 0:
                direct_family_cooling = 1
            route_cooling = proxy_cooling + direct_family_cooling
            active_route_cooldowns += route_cooling
            earliest_reset = min((float(rc["reset_at"]) for rc in route_cds), default=(reset_at if remaining > 0 else 0.0))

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
                    "quota_scope": str(meta.get("quota_scope", "ip")),
                    "route_cooldowns": route_cds,
                    "direct_remaining_seconds": direct_rem,
                    "direct_reset_at": direct_reset if direct_rem > 0 else 0.0,
                    "direct_families_cooling": direct_families_cooling,
                    "proxy_cooling_count": proxy_cooling,
                    "route_cooling_count": route_cooling,
                    "earliest_reset_at": earliest_reset if route_cooling > 0 else 0.0,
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
            "active_route_cooldowns": active_route_cooldowns,
            "next_reset_seconds": max(0, int(round(next_reset_at - now))) if next_reset_at > now else 0,
        }
        with self._cache_lock:
            if self._cache_gen == snap_gen and self._cache_ts > 0.0:
                self._cached_snapshot = result
                self._cached_snapshot_gen = snap_gen
                self._cached_snapshot_ts = time.monotonic()
        return result
