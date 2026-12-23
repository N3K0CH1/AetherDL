# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Portions contributed by flychscake under the MIT License — see LICENSE and NOTICE.
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply to N3K0CH1's work — see NOTICE.

"""Thread-safe SQLite persistence layer for AetherDL."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from .fs_io import _fs_exists, _fs_is_file, _fs_mkdir, _fs_stat
from .models import AppSettings, DownloadItem, _sanitize_route_label


def default_db_path() -> Path:
    """Return the XDG-compliant SQLite path for AetherDL."""
    from .platform_utils import data_home

    base = data_home() / "aether-dl"
    _fs_mkdir(base, parents=True, exist_ok=True)
    return base / "aether.db"


class Database:
    """Manages persistent storage of downloads and application settings."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self.db_path = Path(db_path) if db_path is not None else default_db_path()
        _fs_mkdir(self.db_path.parent, parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._closed = False
        self._deleted_download_ids: dict[str, None] = {}
        self._last_quota_prune: float = 0.0
        self._last_cooldown_prune: float = 0.0
        if os.name != "nt":
            try:
                _pre_fd = os.open(str(self.db_path), os.O_CREAT | os.O_RDWR, 0o600)
                os.close(_pre_fd)
            except OSError:
                pass
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        try:
            try:
                os.chmod(self.db_path, 0o600)
            except OSError:
                pass
            self._init_schema()
            self._recover_interrupted()
        except BaseException:
            try:
                self._conn.close()
            except Exception:
                pass
            raise

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA busy_timeout=5000;")
            self._conn.execute("PRAGMA temp_store=MEMORY;")
            self._conn.execute("PRAGMA cache_size=-8000;")
            try:
                self._conn.execute("PRAGMA mmap_size=67108864;")
            except sqlite3.OperationalError:
                pass
            # Restrict WAL/SHM sidecar permissions too (they hold proxy passwords, debrid keys & cookies)
            for suffix in ("", "-wal", "-shm"):
                p_sec = Path(f"{self.db_path}{suffix}")
                if _fs_exists(p_sec):
                    try:
                        os.chmod(p_sec, 0o600)
                    except OSError:
                        pass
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
                    torrent_gid TEXT NOT NULL DEFAULT '',
                    etag TEXT NOT NULL DEFAULT '',
                    last_modified TEXT NOT NULL DEFAULT '',
                    password_protected INTEGER NOT NULL DEFAULT 0,
                    uploaded_bytes INTEGER NOT NULL DEFAULT 0,
                    seeding_elapsed_secs REAL NOT NULL DEFAULT 0.0,
                    route_id TEXT NOT NULL DEFAULT 'direct',
                    route_label TEXT NOT NULL DEFAULT '',
                    extracted_dir TEXT NOT NULL DEFAULT ''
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
                ("etag", "TEXT NOT NULL DEFAULT ''"),
                ("last_modified", "TEXT NOT NULL DEFAULT ''"),
                ("password_protected", "INTEGER NOT NULL DEFAULT 0"),
                ("uploaded_bytes", "INTEGER NOT NULL DEFAULT 0"),
                ("seeding_elapsed_secs", "REAL NOT NULL DEFAULT 0.0"),
                ("route_id", "TEXT NOT NULL DEFAULT 'direct'"),
                ("route_label", "TEXT NOT NULL DEFAULT ''"),
                ("extracted_dir", "TEXT NOT NULL DEFAULT ''"),
            ):
                if col_name not in existing_cols:
                    self._conn.execute(
                        f"ALTER TABLE downloads ADD COLUMN {col_name} {col_def};"
                    )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_downloads_status ON downloads (status);"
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
                CREATE INDEX IF NOT EXISTS idx_quota_ts ON quota_events (ts);
                """
            )
            self._init_host_cooldowns_schema()
            self._init_proxies_schema()

            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )
            self._conn.commit()
            # Restrict WAL/SHM sidecar permissions AFTER first commit (fresh installs create -wal/-shm during commit)
            for suffix in ("", "-wal", "-shm"):
                p_sec = Path(f"{self.db_path}{suffix}")
                if _fs_exists(p_sec):
                    try:
                        os.chmod(p_sec, 0o600)
                    except OSError:
                        pass

    def _init_host_cooldowns_schema(self) -> None:
        """Create or safely migrate host_cooldowns to composite PRIMARY KEY (host_key, route_id)."""
        info = self._conn.execute("PRAGMA table_info(host_cooldowns);").fetchall()
        if not info:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS host_cooldowns (
                    host_key TEXT NOT NULL,
                    route_id TEXT NOT NULL DEFAULT 'direct',
                    reset_at REAL NOT NULL,
                    reason TEXT NOT NULL DEFAULT '',
                    exact INTEGER NOT NULL DEFAULT 1,
                    PRIMARY KEY (host_key, route_id)
                );
                """
            )
        else:
            col_names = {str(r["name"]) for r in info}
            pk_cols = {str(r["name"]) for r in info if int(r["pk"] or 0) > 0}
            if pk_cols != {"host_key", "route_id"}:
                host_expr = "host_key" if "host_key" in col_names else "host"
                route_expr = (
                    "COALESCE(NULLIF(route_id, ''), 'direct')"
                    if "route_id" in col_names
                    else "'direct'"
                )
                reason_expr = "COALESCE(reason, '')" if "reason" in col_names else "''"
                exact_expr = "COALESCE(exact, 1)" if "exact" in col_names else "1"
                with self._conn:
                    self._conn.execute("DROP TABLE IF EXISTS host_cooldowns_v2_mig;")
                    self._conn.execute(
                        """
                        CREATE TABLE host_cooldowns_v2_mig (
                            host_key TEXT NOT NULL,
                            route_id TEXT NOT NULL DEFAULT 'direct',
                            reset_at REAL NOT NULL,
                            reason TEXT NOT NULL DEFAULT '',
                            exact INTEGER NOT NULL DEFAULT 1,
                            PRIMARY KEY (host_key, route_id)
                        );
                        """
                    )
                    self._conn.execute(
                        f"""
                        INSERT OR REPLACE INTO host_cooldowns_v2_mig (
                            host_key, route_id, reset_at, reason, exact
                        )
                        SELECT {host_expr}, {route_expr}, reset_at, {reason_expr}, {exact_expr}
                        FROM host_cooldowns
                        WHERE {host_expr} IS NOT NULL AND {host_expr} != '';
                        """
                    )
                    self._conn.execute("DROP TABLE host_cooldowns;")
                    self._conn.execute(
                        "ALTER TABLE host_cooldowns_v2_mig RENAME TO host_cooldowns;"
                    )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_host_cooldowns_reset ON host_cooldowns (reset_at);"
        )

    def _init_proxies_schema(self) -> None:
        """Create proxies table and perform forward column checks if needed."""
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS proxies (
                id TEXT PRIMARY KEY,
                label TEXT NOT NULL DEFAULT '',
                scheme TEXT NOT NULL DEFAULT 'http',
                host TEXT NOT NULL DEFAULT '',
                port INTEGER NOT NULL DEFAULT 0,
                username TEXT NOT NULL DEFAULT '',
                password TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1,
                tor_isolate INTEGER NOT NULL DEFAULT 0,
                priority INTEGER NOT NULL DEFAULT 0,
                last_ip TEXT NOT NULL DEFAULT '',
                last_latency_ms INTEGER,
                last_ok_at REAL NOT NULL DEFAULT 0.0,
                last_error TEXT NOT NULL DEFAULT '',
                created_at REAL NOT NULL DEFAULT 0.0
            );
            """
        )

    def _recover_interrupted(self) -> None:
        """Reset interrupted downloads on startup without forcing completed archives to re-download."""
        with self._lock:
            extracting_rows = self._conn.execute(
                "SELECT id, save_dir, filename, extra_headers_json, total_bytes, downloaded_bytes FROM downloads WHERE status = 'extracting';"
            ).fetchall()
            for r in extracting_rows:
                try:
                    fname = str(r["filename"] or "").strip()
                    if (
                        fname
                        and fname not in (".", "..")
                        and "/" not in fname
                        and "\\" not in fname
                        and ":" not in fname
                    ):
                        fpath = Path(str(r["save_dir"])) / fname
                        if _fs_exists(fpath):
                            scrubbed_hdrs = "{}"
                            try:
                                raw_h = json.loads(str(r["extra_headers_json"] or "{}"))
                                if isinstance(raw_h, dict):
                                    scrubbed_hdrs = json.dumps(
                                        {k: v for k, v in raw_h.items() if str(k).lower() not in ("cookie", "authorization")}
                                    )
                            except Exception:
                                scrubbed_hdrs = "{}"
                            tot_b = int(r["total_bytes"] or 0)
                            done_b = int(r["downloaded_bytes"] or 0)
                            if _fs_is_file(fpath):
                                fsz = _fs_stat(fpath).st_size
                                if fsz > 0:
                                    tot_b = max(tot_b, fsz)
                                    done_b = tot_b
                            self._conn.execute(
                                """
                                UPDATE downloads
                                SET status = 'completed', speed_bps = 0.0, upload_bps = 0.0, eta_seconds = 0,
                                    completed_at = COALESCE(completed_at, ?),
                                    extra_headers_json = ?,
                                    total_bytes = ?,
                                    downloaded_bytes = ?,
                                    error = CASE WHEN error = '' THEN 'Archive extraction was interrupted — file is complete' ELSE error END
                                WHERE id = ?;
                                """,
                                (time.time(), scrubbed_hdrs, tot_b, done_b, str(r["id"])),
                            )
                            continue
                except OSError:
                    pass
                self._conn.execute(
                    "UPDATE downloads SET status = 'paused', speed_bps = 0.0, upload_bps = 0.0, eta_seconds = 0 WHERE id = ?;",
                    (str(r["id"]),),
                )
            self._conn.execute(
                """
                UPDATE downloads
                SET status = 'paused', speed_bps = 0.0, upload_bps = 0.0, eta_seconds = 0
                WHERE status IN ('downloading', 'seeding');
                """
            )
            self._conn.commit()
            # Restrict WAL/SHM sidecar permissions AFTER first commit (fresh installs create -wal/-shm during commit)
            for suffix in ("", "-wal", "-shm"):
                p_sec = Path(f"{self.db_path}{suffix}")
                if _fs_exists(p_sec):
                    try:
                        os.chmod(p_sec, 0o600)
                    except OSError:
                        pass

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            try:
                self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            except Exception:
                pass
            try:
                self._conn.execute("PRAGMA optimize;")
            except Exception:
                pass
            try:
                self._conn.close()
            except Exception:
                pass

    _UPSERT_DOWNLOAD_SQL = """
                INSERT INTO downloads (
                    id, url, resolved_url, filename, package_name, save_dir,
                    engine, format_id, quality_label, category, thumbnail,
                    total_bytes, downloaded_bytes, speed_bps, eta_seconds,
                    status, error, chunks_json, supports_range,
                    created_at, completed_at, auto_extract, priority, sha256,
                    bitrate_kbps, is_live, live_from_start, container, codec,
                    ydl_format_spec, extra_headers_json,
                    host_key, quota_reset_at, seeders, peers, upload_bps, share_ratio, torrent_gid,
                    etag, last_modified, password_protected, uploaded_bytes, seeding_elapsed_secs,
                    route_id, route_label, extracted_dir
                ) VALUES (
                    ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?,
                    ?, ?,
                    ?, ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?,
                    ?, ?, ?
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
                    torrent_gid = excluded.torrent_gid,
                    etag = excluded.etag,
                    last_modified = excluded.last_modified,
                    password_protected = excluded.password_protected,
                    uploaded_bytes = excluded.uploaded_bytes,
                    seeding_elapsed_secs = excluded.seeding_elapsed_secs,
                    route_id = excluded.route_id,
                    route_label = excluded.route_label,
                    extracted_dir = excluded.extracted_dir;
                """

    @staticmethod
    def _download_row_params(item: DownloadItem) -> tuple[object, ...]:
        return (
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
            str(item.etag),
            str(item.last_modified),
            1 if item.password_protected else 0,
            int(item.uploaded_bytes),
            float(item.seeding_elapsed_secs),
            (eff_rid := (str(item.route_id or "direct").strip() or "direct")),
            "" if eff_rid == "direct" else _sanitize_route_label(str(item.route_label or "")),
            str(item.extracted_dir or ""),
        )

    def _mark_download_deleted_locked(self, download_id: str) -> None:
        if not download_id:
            return
        self._deleted_download_ids.pop(download_id, None)
        self._deleted_download_ids[download_id] = None
        while len(self._deleted_download_ids) > 4096:
            self._deleted_download_ids.pop(next(iter(self._deleted_download_ids)), None)

    def upsert_download(self, item: DownloadItem, *, allow_resurrect: bool = False) -> None:
        params = self._download_row_params(item)
        with self._lock:
            if self._closed:
                return
            if allow_resurrect:
                self._deleted_download_ids.pop(item.id, None)
            elif item.id in self._deleted_download_ids:
                return
            with self._conn:
                self._conn.execute(self._UPSERT_DOWNLOAD_SQL, params)

    def upsert_downloads_batch(self, items: list[DownloadItem], *, allow_resurrect: bool = False) -> None:
        """Persist multiple DownloadItems inside a single atomic SQLite transaction."""
        if not items:
            return
        with self._lock:
            if self._closed:
                return
            if allow_resurrect:
                for it in items:
                    self._deleted_download_ids.pop(it.id, None)
                rows = [self._download_row_params(it) for it in items]
            else:
                rows = [
                    self._download_row_params(it)
                    for it in items
                    if it.id not in self._deleted_download_ids
                ]
            if not rows:
                return
            with self._conn:
                self._conn.executemany(self._UPSERT_DOWNLOAD_SQL, rows)

    def update_download_progress(
        self,
        download_id: str,
        *,
        total_bytes: int,
        downloaded_bytes: int,
        speed_bps: float,
        eta_seconds: int,
        chunks: list[dict[str, int]] | None = None,
        seeders: int | None = None,
        peers: int | None = None,
        upload_bps: float | None = None,
        share_ratio: float | None = None,
        uploaded_bytes: int | None = None,
        seeding_elapsed_secs: float | None = None,
        status: str | None = None,
        filename: str | None = None,
        route_id: str | None = None,
        route_label: str | None = None,
    ) -> None:
        """Lightweight progress update callable outside DownloadManager._lock."""
        sets = [
            "total_bytes = ?",
            "downloaded_bytes = ?",
            "speed_bps = ?",
            "eta_seconds = ?",
        ]
        params: list[object] = [
            int(total_bytes),
            int(downloaded_bytes),
            float(speed_bps),
            int(eta_seconds),
        ]
        if chunks is not None:
            sets.append("chunks_json = ?")
            params.append(json.dumps(chunks))
        if seeders is not None:
            sets.append("seeders = ?")
            params.append(int(seeders))
        if peers is not None:
            sets.append("peers = ?")
            params.append(int(peers))
        if upload_bps is not None:
            sets.append("upload_bps = ?")
            params.append(float(upload_bps))
        if share_ratio is not None:
            sets.append("share_ratio = ?")
            params.append(float(share_ratio))
        if uploaded_bytes is not None:
            sets.append("uploaded_bytes = ?")
            params.append(int(uploaded_bytes))
        if seeding_elapsed_secs is not None:
            sets.append("seeding_elapsed_secs = ?")
            params.append(float(seeding_elapsed_secs))
        if status is not None:
            sets.append("status = ?")
            params.append(str(status))
        if filename is not None:
            sets.append("filename = ?")
            params.append(str(filename))
        eff_route_id_norm: str | None = None
        if route_id is not None:
            eff_route_id_norm = str(route_id or "direct").strip() or "direct"
            sets.append("route_id = ?")
            params.append(eff_route_id_norm)
        if route_label is not None:
            sets.append("route_label = ?")
            params.append("" if eff_route_id_norm == "direct" else _sanitize_route_label(str(route_label)))
        elif eff_route_id_norm == "direct":
            sets.append("route_label = ?")
            params.append("")
        params.append(download_id)
        sql = f"UPDATE downloads SET {', '.join(sets)} WHERE id = ? AND status IN ('downloading', 'seeding');"
        with self._lock:
            if self._closed:
                return
            with self._conn:
                self._conn.execute(sql, params)

    def get_all_downloads(self) -> list[DownloadItem]:
        with self._lock:
            if self._closed:
                return []
            rows = self._conn.execute(
                "SELECT * FROM downloads ORDER BY priority DESC, created_at DESC;"
            ).fetchall()
        items: list[DownloadItem] = []
        for row in rows:
            data = dict(row)
            raw_chunks_json = (data.pop("chunks_json", "[]") or "").strip()
            try:
                parsed_chunks = json.loads(raw_chunks_json or "[]")
                if isinstance(parsed_chunks, list):
                    data["chunks"] = parsed_chunks
                else:
                    # Non-list chunks_json: reset downloaded_bytes so a preallocated zero-filled .aetherpart
                    # can never be mistaken for a completed single-stream file on resume.
                    data["chunks"] = []
                    data["downloaded_bytes"] = 0
            except Exception:
                data["chunks"] = []
                if raw_chunks_json:
                    data["downloaded_bytes"] = 0
            try:
                parsed_hdrs = json.loads(data.pop("extra_headers_json", "{}") or "{}")
                data["extra_headers"] = parsed_hdrs if isinstance(parsed_hdrs, dict) else {}
            except Exception:
                data["extra_headers"] = {}
            data["supports_range"] = bool(data.get("supports_range", 0))
            data["auto_extract"] = bool(data.get("auto_extract", 1))
            data["is_live"] = bool(data.get("is_live", 0))
            data["live_from_start"] = bool(data.get("live_from_start", 0))
            data["password_protected"] = bool(data.get("password_protected", 0))
            items.append(DownloadItem.from_dict(data))
        return items

    def delete_download(self, download_id: str) -> None:
        with self._lock:
            if self._closed:
                return
            self._mark_download_deleted_locked(download_id)
            with self._conn:
                self._conn.execute("DELETE FROM downloads WHERE id = ?;", (download_id,))

    def clear_completed_downloads(self) -> list[str]:
        with self._lock:
            if self._closed:
                return []
            with self._conn:
                rows = self._conn.execute(
                    "SELECT id FROM downloads WHERE status = 'completed';"
                ).fetchall()
                ids = [str(r["id"]) for r in rows]
                for did in ids:
                    self._mark_download_deleted_locked(did)
                if ids:
                    self._conn.execute("DELETE FROM downloads WHERE status = 'completed';")
            return ids

    def get_meta_flag(self, key: str) -> bool:
        """Read an internal boolean metadata flag (not overwritten by `save_settings`)."""
        clean_k = f"_meta_{str(key or '').strip()}"
        if clean_k == "_meta_":
            return False
        with self._lock:
            if self._closed:
                return False
            row = self._conn.execute(
                "SELECT value FROM settings WHERE key = ? LIMIT 1;",
                (clean_k,),
            ).fetchone()
        if row is None:
            return False
        try:
            return bool(json.loads(row["value"]))
        except Exception:
            return str(row["value"]).strip().lower() in ("1", "true", "yes")

    def set_meta_flag(self, key: str, value: bool) -> None:
        """Persist an internal boolean metadata flag in `settings`."""
        clean_k = f"_meta_{str(key or '').strip()}"
        if clean_k == "_meta_":
            return
        with self._lock:
            if self._closed:
                return
            with self._conn:
                self._conn.execute(
                    """
                    INSERT INTO settings (key, value) VALUES (?, ?)
                    ON CONFLICT(key) DO UPDATE SET value = excluded.value;
                    """,
                    (clean_k, json.dumps(bool(value))),
                )

    def load_settings(self) -> AppSettings:
        with self._lock:
            if self._closed:
                return AppSettings()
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
            if self._closed:
                return
            with self._conn:
                for key, value in data.items():
                    self._conn.execute(
                        """
                        INSERT INTO settings (key, value) VALUES (?, ?)
                        ON CONFLICT(key) DO UPDATE SET value = excluded.value;
                        """,
                        (key, json.dumps(value)),
                    )

    def record_quota_bytes(self, host: str, num_bytes: int, ts: float | None = None) -> None:
        """Record transferred bytes for rolling host-quota transparency."""
        if not host or num_bytes <= 0:
            return
        now = time.time() if ts is None else float(ts)
        with self._lock:
            if self._closed:
                return
            mono = time.monotonic()
            prune = (mono - self._last_quota_prune) >= 300.0 or ts is not None
            with self._conn:
                self._conn.execute(
                    "INSERT INTO quota_events (host, bytes, ts) VALUES (?, ?, ?);",
                    (host, int(num_bytes), now),
                )
                # Prune events older than 48h periodically rather than on every insert
                if prune:
                    self._conn.execute("DELETE FROM quota_events WHERE ts < ?;", (now - 48 * 3600,))
            if prune:
                self._last_quota_prune = mono

    def get_rolling_quota_totals(self, host_windows: dict[str, int]) -> dict[str, int]:
        """Compute rolling transferred bytes across all hosts using indexed SQL aggregation."""
        if not host_windows:
            return {}
        now = time.time()
        totals: dict[str, int] = {h: 0 for h in host_windows}
        by_window: dict[int, list[str]] = {}
        for h, w in host_windows.items():
            by_window.setdefault(max(1, int(w)), []).append(h)
        with self._lock:
            if self._closed:
                return totals
            for win_s, hosts in by_window.items():
                cutoff = now - win_s
                placeholders = ",".join("?" for _ in hosts)
                rows = self._conn.execute(
                    f"SELECT host, COALESCE(SUM(bytes), 0) AS total "
                    f"FROM quota_events WHERE host IN ({placeholders}) AND ts >= ? GROUP BY host;",
                    (*hosts, cutoff),
                ).fetchall()
                for r in rows:
                    totals[str(r["host"])] = int(r["total"] or 0)
        return totals

    def set_host_cooldown(
        self,
        host_key: str,
        reset_at: float,
        reason: str = "",
        exact: bool = True,
        route_id: str = "direct",
    ) -> None:
        if not host_key:
            return
        rk = str(route_id or "direct").strip() or "direct"
        now = time.time()
        with self._lock:
            if self._closed:
                return
            with self._conn:
                self._conn.execute(
                    """
                    INSERT INTO host_cooldowns (host_key, route_id, reset_at, reason, exact)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(host_key, route_id) DO UPDATE SET
                        reset_at = excluded.reset_at,
                        reason = excluded.reason,
                        exact = excluded.exact;
                    """,
                    (str(host_key), rk, float(reset_at), str(reason), 1 if exact else 0),
                )
                self._conn.execute("DELETE FROM host_cooldowns WHERE reset_at <= ?;", (now,))

    def get_host_cooldown(
        self,
        host_key: str,
        route_id: str = "direct",
    ) -> dict[str, Any] | None:
        if not host_key:
            return None
        rk = str(route_id or "direct").strip() or "direct"
        now = time.time()
        with self._lock:
            if self._closed:
                return None
            row = self._conn.execute(
                """
                SELECT host_key, route_id, reset_at, reason, exact
                FROM host_cooldowns
                WHERE host_key = ? AND route_id = ? AND reset_at > ?;
                """,
                (str(host_key), rk, now),
            ).fetchone()
        if row is None:
            return None
        return {
            "host_key": str(row["host_key"]),
            "route_id": str(row["route_id"]),
            "reset_at": float(row["reset_at"]),
            "reason": str(row["reason"] or ""),
            "exact": bool(row["exact"]),
        }

    def clear_host_cooldown(self, host_key: str, route_id: str | None = None) -> None:
        if not host_key:
            return
        with self._lock:
            if self._closed:
                return
            with self._conn:
                if route_id is None:
                    self._conn.execute(
                        "DELETE FROM host_cooldowns WHERE host_key = ?;",
                        (str(host_key),),
                    )
                else:
                    rk = str(route_id or "direct").strip() or "direct"
                    if rk != "direct" and "#" not in rk:
                        esc = rk.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                        self._conn.execute(
                            "DELETE FROM host_cooldowns WHERE host_key = ? AND (route_id = ? OR route_id LIKE ? ESCAPE '\\');",
                            (str(host_key), rk, f"{esc}#%"),
                        )
                    else:
                        self._conn.execute(
                            "DELETE FROM host_cooldowns WHERE host_key = ? AND route_id = ?;",
                            (str(host_key), rk),
                        )

    def clear_route_cooldowns(self, route_id: str | None = None) -> None:
        """Delete active cooldowns across all hosts for a removed/re-pointed proxy route (or all non-direct routes)."""
        with self._lock:
            if self._closed:
                return
            with self._conn:
                if route_id is None:
                    self._conn.execute(
                        "DELETE FROM host_cooldowns WHERE route_id NOT IN ('direct', 'direct_ipv4', 'direct_ipv6');"
                    )
                else:
                    rk = str(route_id or "").strip()
                    if not rk or rk == "direct":
                        return
                    if "#" not in rk:
                        esc = rk.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                        self._conn.execute(
                            "DELETE FROM host_cooldowns WHERE route_id = ? OR route_id LIKE ? ESCAPE '\\';",
                            (rk, f"{esc}#%"),
                        )
                    else:
                        self._conn.execute(
                            "DELETE FROM host_cooldowns WHERE route_id = ?;",
                            (rk,),
                        )

    def reset_host_quota_bytes(self, host: str) -> None:
        with self._lock:
            if self._closed:
                return
            with self._conn:
                self._conn.execute("DELETE FROM quota_events WHERE host = ?;", (host,))

    def get_all_host_route_cooldowns(self) -> list[dict[str, Any]]:
        now = time.time()
        mono = time.monotonic()
        with self._lock:
            if self._closed:
                return []
            rows = self._conn.execute(
                """
                SELECT host_key, route_id, reset_at, reason, exact
                FROM host_cooldowns
                WHERE reset_at > ?
                ORDER BY host_key ASC, CASE WHEN route_id = 'direct' THEN 0 ELSE 1 END ASC, reset_at ASC;
                """,
                (now,),
            ).fetchall()
            if (mono - self._last_cooldown_prune) >= 300.0:
                self._last_cooldown_prune = mono
                if self._conn.execute(
                    "SELECT 1 FROM host_cooldowns WHERE reset_at <= ? LIMIT 1;",
                    (now,),
                ).fetchone():
                    with self._conn:
                        self._conn.execute("DELETE FROM host_cooldowns WHERE reset_at <= ?;", (now,))
        return [
            {
                "host_key": str(r["host_key"]),
                "route_id": str(r["route_id"]),
                "reset_at": float(r["reset_at"]),
                "reason": str(r["reason"] or ""),
                "exact": bool(r["exact"]),
            }
            for r in rows
        ]

    def get_all_host_cooldowns(self) -> dict[str, dict[str, object]]:
        route_rows = self.get_all_host_route_cooldowns()
        out: dict[str, dict[str, object]] = {}
        for r in route_rows:
            hk = str(r["host_key"])
            if hk not in out or r["route_id"] == "direct":
                out[hk] = {
                    "reset_at": float(r["reset_at"]),
                    "reason": str(r["reason"] or ""),
                    "exact": bool(r["exact"]),
                }
        return out

    # ── Proxies Persistence ─────────────────────────────────────────────

    @staticmethod
    def _row_to_proxy_dict(row: sqlite3.Row) -> dict[str, Any]:
        lat = row["last_latency_ms"]
        return {
            "id": str(row["id"]),
            "label": _sanitize_route_label(str(row["label"] or "")),
            "scheme": str(row["scheme"] or "http"),
            "host": str(row["host"] or ""),
            "port": int(row["port"] or 0),
            "username": str(row["username"] or ""),
            "password": str(row["password"] or ""),
            "enabled": bool(row["enabled"]),
            "tor_isolate": bool(row["tor_isolate"]),
            "priority": int(row["priority"] or 0),
            "last_ip": str(row["last_ip"] or ""),
            "last_latency_ms": int(lat) if lat is not None else None,
            "last_ok_at": float(row["last_ok_at"] or 0.0),
            "last_error": str(row["last_error"] or ""),
            "created_at": float(row["created_at"] or 0.0),
        }

    def list_proxies(self) -> list[dict[str, Any]]:
        with self._lock:
            if self._closed:
                return []
            rows = self._conn.execute(
                "SELECT * FROM proxies ORDER BY priority DESC, created_at ASC, rowid ASC, id ASC;"
            ).fetchall()
        return [self._row_to_proxy_dict(r) for r in rows]

    def upsert_proxy(self, proxy: dict[str, Any]) -> None:
        pid = str(proxy.get("id") or "").strip()
        if not pid:
            raise ValueError("Proxy id is required")
        lat_raw = proxy.get("last_latency_ms")
        lat_val = int(lat_raw) if lat_raw is not None else None
        params = (
            pid,
            _sanitize_route_label(str(proxy.get("label") or "")),
            str(proxy.get("scheme") or "http").strip().lower(),
            str(proxy.get("host") or "").strip(),
            int(proxy.get("port") or 0),
            str(proxy.get("username") or ""),
            str(proxy.get("password") or ""),
            1 if proxy.get("enabled", True) else 0,
            1 if proxy.get("tor_isolate", False) else 0,
            int(proxy.get("priority") or 0),
            str(proxy.get("last_ip") or ""),
            lat_val,
            float(proxy.get("last_ok_at") or 0.0),
            str(proxy.get("last_error") or ""),
            float(proxy.get("created_at") or time.time()),
        )
        with self._lock:
            if self._closed:
                return
            with self._conn:
                self._conn.execute(
                    """
                    INSERT INTO proxies (
                        id, label, scheme, host, port, username, password,
                        enabled, tor_isolate, priority,
                        last_ip, last_latency_ms, last_ok_at, last_error, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        label = excluded.label,
                        scheme = excluded.scheme,
                        host = excluded.host,
                        port = excluded.port,
                        username = excluded.username,
                        password = excluded.password,
                        enabled = excluded.enabled,
                        tor_isolate = excluded.tor_isolate,
                        priority = excluded.priority,
                        last_ip = excluded.last_ip,
                        last_latency_ms = excluded.last_latency_ms,
                        last_ok_at = excluded.last_ok_at,
                        last_error = excluded.last_error;
                    """,
                    params,
                )

    def delete_proxy(self, proxy_id: str) -> bool:
        if not proxy_id:
            return False
        with self._lock:
            if self._closed:
                return False
            with self._conn:
                cur = self._conn.execute("DELETE FROM proxies WHERE id = ?;", (str(proxy_id),))
                return (cur.rowcount or 0) > 0

    def clear_proxies(self) -> int:
        with self._lock:
            if self._closed:
                return 0
            with self._conn:
                cur = self._conn.execute("DELETE FROM proxies;")
                return int(cur.rowcount or 0)
