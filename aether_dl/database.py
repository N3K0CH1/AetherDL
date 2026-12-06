"""Thread-safe SQLite persistence layer for AetherDL."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path

from .models import AppSettings, DownloadItem


def default_db_path() -> Path:
    """Return the XDG-compliant SQLite path for AetherDL."""
    from .platform_utils import data_home

    base = data_home() / "aether-dl"
    base.mkdir(parents=True, exist_ok=True)
    return base / "aether.db"


class Database:
    """Manages persistent storage of downloads and application settings."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self.db_path = Path(db_path) if db_path is not None else default_db_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        self._recover_interrupted()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS downloads (
                    id TEXT PRIMARY KEY,
                    url TEXT NOT NULL,
                    resolved_url TEXT NOT NULL DEFAULT '',
                    filename TEXT NOT NULL,
                    package_name TEXT NOT NULL DEFAULT 'Direct Downloads',
                    save_dir TEXT NOT NULL,
                    engine TEXT NOT NULL DEFAULT 'http',
                    format_id TEXT NOT NULL DEFAULT 'best',
                    quality_label TEXT NOT NULL DEFAULT 'Original',
                    category TEXT NOT NULL DEFAULT 'other',
                    thumbnail TEXT NOT NULL DEFAULT '',
                    total_bytes INTEGER NOT NULL DEFAULT 0,
                    downloaded_bytes INTEGER NOT NULL DEFAULT 0,
                    speed_bps REAL NOT NULL DEFAULT 0.0,
                    eta_seconds INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'queued',
                    error TEXT NOT NULL DEFAULT '',
                    chunks_json TEXT NOT NULL DEFAULT '[]',
                    supports_range INTEGER NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL,
                    completed_at REAL,
                    auto_extract INTEGER NOT NULL DEFAULT 1,
                    priority INTEGER NOT NULL DEFAULT 0,
                    sha256 TEXT NOT NULL DEFAULT '',
                    bitrate_kbps INTEGER NOT NULL DEFAULT 0,
                    is_live INTEGER NOT NULL DEFAULT 0,
                    live_from_start INTEGER NOT NULL DEFAULT 0,
                    container TEXT NOT NULL DEFAULT 'auto',
                    codec TEXT NOT NULL DEFAULT 'auto',
                    ydl_format_spec TEXT NOT NULL DEFAULT '',
                    extra_headers_json TEXT NOT NULL DEFAULT '{}',
                    host_key TEXT NOT NULL DEFAULT '',
                    quota_reset_at REAL NOT NULL DEFAULT 0.0,
                    seeders INTEGER NOT NULL DEFAULT 0,
                    peers INTEGER NOT NULL DEFAULT 0,
                    upload_bps REAL NOT NULL DEFAULT 0.0,
                    share_ratio REAL NOT NULL DEFAULT 0.0,
                    torrent_gid TEXT NOT NULL DEFAULT ''
                );
                """
            )
            # Safe forward schema migrations for existing installations
            existing_cols = {
                row["name"]
                for row in self._conn.execute("PRAGMA table_info(downloads);").fetchall()
            }
            for col_name, col_def in (
                ("priority", "INTEGER NOT NULL DEFAULT 0"),
                ("sha256", "TEXT NOT NULL DEFAULT ''"),
                ("bitrate_kbps", "INTEGER NOT NULL DEFAULT 0"),
                ("is_live", "INTEGER NOT NULL DEFAULT 0"),
                ("live_from_start", "INTEGER NOT NULL DEFAULT 0"),
                ("container", "TEXT NOT NULL DEFAULT 'auto'"),
                ("codec", "TEXT NOT NULL DEFAULT 'auto'"),
                ("ydl_format_spec", "TEXT NOT NULL DEFAULT ''"),
                ("extra_headers_json", "TEXT NOT NULL DEFAULT '{}'"),
                ("host_key", "TEXT NOT NULL DEFAULT ''"),
                ("quota_reset_at", "REAL NOT NULL DEFAULT 0.0"),
                ("seeders", "INTEGER NOT NULL DEFAULT 0"),
                ("peers", "INTEGER NOT NULL DEFAULT 0"),
                ("upload_bps", "REAL NOT NULL DEFAULT 0.0"),
                ("share_ratio", "REAL NOT NULL DEFAULT 0.0"),
                ("torrent_gid", "TEXT NOT NULL DEFAULT ''"),
            ):
                if col_name not in existing_cols:
                    self._conn.execute(
                        f"ALTER TABLE downloads ADD COLUMN {col_name} {col_def};"
                    )

            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS quota_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    host TEXT NOT NULL,
                    bytes INTEGER NOT NULL,
                    ts REAL NOT NULL
                );
                """
            )
            self._conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_quota_host_ts ON quota_events (host, ts);
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS host_cooldowns (
                    host TEXT PRIMARY KEY,
                    reset_at REAL NOT NULL,
                    reason TEXT NOT NULL DEFAULT '',
                    exact INTEGER NOT NULL DEFAULT 1
                );
                """
            )

            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )
            self._conn.commit()

    def _recover_interrupted(self) -> None:
        """Reset any previously active or seeding downloads to paused on startup."""
        with self._lock:
            self._conn.execute(
                """
                UPDATE downloads
                SET status = 'paused', speed_bps = 0.0, upload_bps = 0.0, eta_seconds = 0
                WHERE status IN ('downloading', 'extracting', 'seeding');
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def upsert_download(self, item: DownloadItem) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO downloads (
                    id, url, resolved_url, filename, package_name, save_dir,
                    engine, format_id, quality_label, category, thumbnail,
                    total_bytes, downloaded_bytes, speed_bps, eta_seconds,
                    status, error, chunks_json, supports_range,
                    created_at, completed_at, auto_extract, priority, sha256,
                    bitrate_kbps, is_live, live_from_start, container, codec,
                    ydl_format_spec, extra_headers_json,
                    host_key, quota_reset_at, seeders, peers, upload_bps, share_ratio, torrent_gid
                ) VALUES (
                    ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?,
                    ?, ?,
                    ?, ?, ?, ?, ?, ?, ?
                )
                ON CONFLICT(id) DO UPDATE SET
                    url = excluded.url,
                    resolved_url = excluded.resolved_url,
                    filename = excluded.filename,
                    package_name = excluded.package_name,
                    save_dir = excluded.save_dir,
                    engine = excluded.engine,
                    format_id = excluded.format_id,
                    quality_label = excluded.quality_label,
                    category = excluded.category,
                    thumbnail = excluded.thumbnail,
                    total_bytes = excluded.total_bytes,
                    downloaded_bytes = excluded.downloaded_bytes,
                    speed_bps = excluded.speed_bps,
                    eta_seconds = excluded.eta_seconds,
                    status = excluded.status,
                    error = excluded.error,
                    chunks_json = excluded.chunks_json,
                    supports_range = excluded.supports_range,
                    completed_at = excluded.completed_at,
                    auto_extract = excluded.auto_extract,
                    priority = excluded.priority,
                    sha256 = excluded.sha256,
                    bitrate_kbps = excluded.bitrate_kbps,
                    is_live = excluded.is_live,
                    live_from_start = excluded.live_from_start,
                    container = excluded.container,
                    codec = excluded.codec,
                    ydl_format_spec = excluded.ydl_format_spec,
                    extra_headers_json = excluded.extra_headers_json,
                    host_key = excluded.host_key,
                    quota_reset_at = excluded.quota_reset_at,
                    seeders = excluded.seeders,
                    peers = excluded.peers,
                    upload_bps = excluded.upload_bps,
                    share_ratio = excluded.share_ratio,
                    torrent_gid = excluded.torrent_gid;
                """,
                (
                    item.id,
                    item.url,
                    item.resolved_url,
                    item.filename,
                    item.package_name,
                    item.save_dir,
                    item.engine,
                    item.format_id,
                    item.quality_label,
                    item.category,
                    item.thumbnail,
                    int(item.total_bytes),
                    int(item.downloaded_bytes),
                    float(item.speed_bps),
                    int(item.eta_seconds),
                    item.status,
                    item.error,
                    json.dumps(item.chunks),
                    1 if item.supports_range else 0,
                    float(item.created_at),
                    item.completed_at,
                    1 if item.auto_extract else 0,
                    int(item.priority),
                    str(item.sha256),
                    int(item.bitrate_kbps),
                    1 if item.is_live else 0,
                    1 if item.live_from_start else 0,
                    str(item.container),
                    str(item.codec),
                    str(item.ydl_format_spec),
                    json.dumps(item.extra_headers or {}),
                    str(item.host_key),
                    float(item.quota_reset_at),
                    int(item.seeders),
                    int(item.peers),
                    float(item.upload_bps),
                    float(item.share_ratio),
                    str(item.torrent_gid),
                ),
            )
            self._conn.commit()

    def get_all_downloads(self) -> list[DownloadItem]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM downloads ORDER BY priority DESC, created_at DESC;"
            ).fetchall()
        items: list[DownloadItem] = []
        for row in rows:
            data = dict(row)
            data["chunks"] = json.loads(data.pop("chunks_json", "[]") or "[]")
            data["extra_headers"] = json.loads(data.pop("extra_headers_json", "{}") or "{}")
            data["supports_range"] = bool(data.get("supports_range", 0))
            data["auto_extract"] = bool(data.get("auto_extract", 1))
            data["is_live"] = bool(data.get("is_live", 0))
            data["live_from_start"] = bool(data.get("live_from_start", 0))
            items.append(DownloadItem.from_dict(data))
        return items

    def delete_download(self, download_id: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM downloads WHERE id = ?;", (download_id,))
            self._conn.commit()

    def clear_completed_downloads(self) -> list[str]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id FROM downloads WHERE status = 'completed';"
            ).fetchall()
            ids = [str(r["id"]) for r in rows]
            self._conn.execute("DELETE FROM downloads WHERE status = 'completed';")
            self._conn.commit()
            return ids

    def load_settings(self) -> AppSettings:
        with self._lock:
            rows = self._conn.execute("SELECT key, value FROM settings;").fetchall()
        raw: dict[str, object] = {}
        for row in rows:
            try:
                raw[row["key"]] = json.loads(row["value"])
            except Exception:
                raw[row["key"]] = row["value"]
        return AppSettings.from_dict(raw)

    def save_settings(self, settings: AppSettings) -> None:
        data = settings.to_dict()
        with self._lock:
            for key, value in data.items():
                self._conn.execute(
                    """
                    INSERT INTO settings (key, value) VALUES (?, ?)
                    ON CONFLICT(key) DO UPDATE SET value = excluded.value;
                    """,
                    (key, json.dumps(value)),
                )
            self._conn.commit()

    def record_quota_bytes(self, host: str, num_bytes: int, ts: float | None = None) -> None:
        """Record transferred bytes for rolling host-quota transparency."""
        if not host or num_bytes <= 0:
            return
        now = time.time() if ts is None else float(ts)
        with self._lock:
            self._conn.execute(
                "INSERT INTO quota_events (host, bytes, ts) VALUES (?, ?, ?);",
                (host, int(num_bytes), now),
            )
            # Prune events older than 48h to keep the table tiny
            self._conn.execute("DELETE FROM quota_events WHERE ts < ?;", (now - 48 * 3600,))
            self._conn.commit()

    def get_rolling_quota_bytes(self, host: str, window_seconds: int) -> int:
        cutoff = time.time() - max(1, int(window_seconds))
        with self._lock:
            row = self._conn.execute(
                "SELECT COALESCE(SUM(bytes), 0) AS total FROM quota_events WHERE host = ? AND ts >= ?;",
                (host, cutoff),
            ).fetchone()
        return int(row["total"] if row else 0)

    def get_rolling_quota_totals(self, host_windows: dict[str, int]) -> dict[str, int]:
        """Compute rolling transferred bytes across all hosts in a single SQLite read."""
        if not host_windows:
            return {}
        now = time.time()
        max_window = max(max(1, int(w)) for w in host_windows.values())
        min_cutoff = now - max_window
        totals: dict[str, int] = {h: 0 for h in host_windows}
        cutoffs = {h: now - max(1, int(w)) for h, w in host_windows.items()}
        with self._lock:
            rows = self._conn.execute(
                "SELECT host, bytes, ts FROM quota_events WHERE ts >= ?;",
                (min_cutoff,),
            ).fetchall()
        for r in rows:
            h = str(r["host"])
            c = cutoffs.get(h)
            if c is not None and float(r["ts"]) >= c:
                totals[h] += int(r["bytes"])
        return totals

    def set_host_cooldown(self, host: str, reset_at: float, reason: str = "", exact: bool = True) -> None:
        if not host:
            return
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO host_cooldowns (host, reset_at, reason, exact)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(host) DO UPDATE SET
                    reset_at = excluded.reset_at,
                    reason = excluded.reason,
                    exact = excluded.exact;
                """,
                (host, float(reset_at), str(reason), 1 if exact else 0),
            )
            self._conn.commit()

    def clear_host_cooldown(self, host: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM host_cooldowns WHERE host = ?;", (host,))
            self._conn.commit()

    def reset_host_quota_bytes(self, host: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM quota_events WHERE host = ?;", (host,))
            self._conn.commit()

    def get_all_host_cooldowns(self) -> dict[str, dict[str, object]]:
        now = time.time()
        with self._lock:
            cur = self._conn.execute("DELETE FROM host_cooldowns WHERE reset_at <= ?;", (now,))
            if cur.rowcount:
                self._conn.commit()
            rows = self._conn.execute("SELECT host, reset_at, reason, exact FROM host_cooldowns;").fetchall()
        return {
            str(r["host"]): {
                "reset_at": float(r["reset_at"]),
                "reason": str(r["reason"] or ""),
                "exact": bool(r["exact"]),
            }
            for r in rows
        }
