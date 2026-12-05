"""Per-host rolling download quota ledger and exact cooldown reset tracker."""

from __future__ import annotations

import time
from typing import Any
from urllib.parse import urlparse

from .database import Database

# Catalog of known quota-limited free file hosts.
# soft_limit_bytes is informational only (0 = timer/per-file limit rather than byte cap).
QUOTA_HOSTS: dict[str, dict[str, Any]] = {
    "mega": {
        "label": "MEGA",
        "window_seconds": 6 * 3600,
        "soft_limit_bytes": 5 * 1024 * 1024 * 1024,  # ~5 GiB rolling ~6h IP window
        "note": "Free IP window (~5 GB / ~6h). Exact reset timer arrives when limit trips (HTTP 509).",
    },
    "pixeldrain": {
        "label": "Pixeldrain",
        "window_seconds": 24 * 3600,
        "soft_limit_bytes": 6 * 1024 * 1024 * 1024,  # ~6 GiB rolling 24h free IP cap
        "note": "Rolling 24h IP cap (~6 GB free before throttling / HTTP 429).",
    },
    "1fichier": {
        "label": "1Fichier",
        "window_seconds": 3600,
        "soft_limit_bytes": 0,
        "note": "Cooldown wait timer between free downloads on the same IP.",
    },
    "gdrive": {
        "label": "Google Drive",
        "window_seconds": 24 * 3600,
        "soft_limit_bytes": 0,
        "note": "Shared files have a 24h global download cap when heavily mirrored.",
    },
}


def host_key_from_url(url: str) -> str:
    """Map a URL to its canonical quota host key, or '' if unmetered."""
    host = (urlparse(url).hostname or "").lower()
    if host in ("mega.nz", "mega.co.nz") or host.endswith(".mega.nz") or host.endswith(".mega.co.nz"):
        return "mega"
    if host == "pixeldrain.com" or host.endswith(".pixeldrain.com"):
        return "pixeldrain"
    if host == "1fichier.com" or host.endswith(".1fichier.com"):
        return "1fichier"
    if host in ("drive.google.com", "docs.google.com", "drive.usercontent.google.com"):
        return "gdrive"
    return ""


class QuotaTracker:
    """Tracks rolling local bytes transferred and exact server cooldown reset times."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def record_transfer(self, host_key: str, byte_count: int) -> None:
        if host_key in QUOTA_HOSTS and byte_count > 0:
            self.db.record_quota_bytes(host_key, byte_count)

    def set_cooldown(
        self,
        host_key: str,
        wait_seconds: int,
        reason: str = "",
        exact: bool = True,
    ) -> float:
        wait = max(60, int(wait_seconds))
        reset_at = time.time() + wait
        if host_key:
            self.db.set_host_cooldown(host_key, reset_at, reason, exact=exact)
        return reset_at

    def clear_cooldown(self, host_key: str) -> None:
        if host_key:
            self.db.clear_host_cooldown(host_key)

    def get_snapshot(self) -> dict[str, Any]:
        """Return transparent per-host quota usage (this device) and exact reset countdowns."""
        now = time.time()
        cooldowns = self.db.get_all_host_cooldowns()
        hosts_out: list[dict[str, Any]] = []
        active_cooldowns = 0
        next_reset_at = 0.0

        for hkey, meta in QUOTA_HOSTS.items():
            used = self.db.get_rolling_quota_bytes(hkey, int(meta["window_seconds"]))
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

        return {
            "hosts": hosts_out,
            "active_cooldowns": active_cooldowns,
            "next_reset_seconds": max(0, int(round(next_reset_at - now))) if next_reset_at > now else 0,
        }
