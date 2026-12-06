"""Multi-chunk HTTP/HTTPS, MEGA AES-CTR, BitTorrent (aria2c), FTP/FTPS, Data-URI, and yt-dlp download engine."""

from __future__ import annotations

import base64
import ftplib
import hashlib
import os
import shutil
import subprocess
import tarfile
import threading
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable
from urllib.parse import unquote, urlparse

import httpx

from .cookies import load_cookie_jar, ydl_cookie_opts
from .database import Database
from .host_resolvers import is_file_host, resolve_file_host
from .link_analyzer import (
    _SilentYdlLogger,
    normalize_share_url,
)
from .mega_engine import (
    MegaQuotaExceeded,
    parse_mega_time_left,
    parse_retry_after_header,
    resolve_mega_url,
    stream_mega_file,
)
from .models import AppSettings, DownloadItem
from .net_utils import (
    USER_AGENT,
    origin_referer,
    parse_content_disposition,
    sanitize_filename,
)
from .platform_utils import detect_js_runtimes, find_7z, find_unrar, has_ffmpeg
from .quotas import QuotaTracker, host_key_from_url
from .torrent_engine import create_torrent_backend, has_torrent_engine, resolve_torrent_engine_id

try:
    import yt_dlp
except ImportError:  # pragma: no cover
    yt_dlp = None  # type: ignore[assignment]


ARCHIVE_SUFFIXES = (".zip", ".tar.gz", ".tgz", ".tar.xz", ".txz", ".tar.bz2", ".tbz2", ".7z", ".rar")
CHUNK_THRESHOLD_BYTES = 1024 * 1024  # 1 MiB
MAX_CHUNK_RETRIES = 3

SINGLE_CONNECTION_HOSTS: frozenset[str] = frozenset({
    "dailyuploads",
    "usersdrive",
    "katfile",
    "rapidgator",
    "rg.to",
    "ddownload",
    "ddl.to",
    "fileq",
    "1fichier",
    "workupload",
    "turbobit",
    "nitroflare",
    "k2s",
    "keep2share",
    "hitfile",
    "fikper",
    "fikper-cdn",
    "vikingfile",
    "vik1ngf1le",
    "send.cm",
    "send.now",
    "datanodes",
    "uploadgig",
    "filefactory",
    "alfafile",
    "megaup",
    "hexupload",
    "mexashare",
    "rapidrar",
    "clicknupload",
    "drop.download",
    "douploads",
    "filedot",
    "uploady",
})

DEBRID_CDN_HINTS: tuple[str, ...] = (
    "real-debrid",
    "rdeb.io",
    "alldebrid",
    "debrid.it",
    "torbox",
    "debrid-link",
    "premiumize",
    "energycdn",
)


class _DownloadPaused(Exception):
    """Internal control-flow signal when a user pauses an active download."""


class _DownloadCancelled(Exception):
    """Internal control-flow signal when a user removes an active download."""


class _QuotaCooldownError(Exception):
    """Signals that a file host reported a quota/rate-limit cooldown."""

    def __init__(self, wait_seconds: int, host_key: str, message: str, exact: bool = True) -> None:
        super().__init__(message)
        self.wait_seconds = max(60, int(wait_seconds))
        self.host_key = host_key
        self.exact = exact


class _HtmlResponseError(RuntimeError):
    """Signals that a filehost transfer unexpectedly returned an HTML webpage instead of the file."""


class _PermanentHttpError(RuntimeError):
    """Signals a permanent HTTP client error (e.g. 404/410/403) that should fail immediately without retrying."""


class _DownshiftToSingleStream(Exception):
    """Signals that multi-chunk download hit strict server concurrency limits and should retry as 1 connection."""


class TokenBucketLimiter:
    """Thread-safe shared bandwidth limiter across all active workers."""

    def __init__(self, kbps: int = 0) -> None:
        self._lock = threading.Lock()
        self._rate_bps = max(0, kbps) * 1024
        self._tokens = float(self._rate_bps)
        self._last = time.monotonic()

    def set_limit_kbps(self, kbps: int) -> None:
        with self._lock:
            self._rate_bps = max(0, int(kbps)) * 1024
            self._tokens = float(self._rate_bps)
            self._last = time.monotonic()

    def consume(self, num_bytes: int, stop_check: Callable[[], bool]) -> None:
        if num_bytes <= 0:
            return
        remaining = float(num_bytes)
        while remaining > 0.0:
            with self._lock:
                if self._rate_bps <= 0:
                    return
                now = time.monotonic()
                elapsed = max(0.0, now - self._last)
                self._last = now
                self._tokens = min(float(self._rate_bps), self._tokens + elapsed * self._rate_bps)
                if self._tokens >= remaining:
                    self._tokens -= remaining
                    return
                if self._tokens >= 1.0:
                    remaining -= self._tokens
                    self._tokens = 0.0
                target_chunk = min(remaining, float(self._rate_bps))
                needed = target_chunk / self._rate_bps
            if stop_check():
                return
            time.sleep(min(0.15, max(0.01, needed)))


def _unique_target_path(
    save_dir: Path,
    filename: str,
    reserved: set[str] | None = None,
) -> Path:
    """Return a non-colliding file path in save_dir."""
    save_dir.mkdir(parents=True, exist_ok=True)
    safe_name = sanitize_filename(filename, "download")
    res_low = reserved or set()

    def _is_free(path: Path) -> bool:
        return (
            path.name.lower() not in res_low
            and not path.exists()
            and not Path(f"{path}.aetherpart").exists()
        )

    candidate = save_dir / safe_name
    if _is_free(candidate):
        return candidate

    lower = safe_name.lower()
    stem = safe_name
    suffix = ""
    for multi_ext in (".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst"):
        if lower.endswith(multi_ext):
            stem = safe_name[: -len(multi_ext)]
            suffix = safe_name[-len(multi_ext) :]
            break
    else:
        p = Path(safe_name)
        stem = p.stem
        suffix = p.suffix

    counter = 1
    while True:
        alt = save_dir / f"{stem} ({counter}){suffix}"
        if _is_free(alt):
            return alt
        counter += 1


def _archive_stem(path: Path) -> str:
    lower = path.name.lower()
    for multi_ext in (".tar.gz", ".tar.xz", ".tar.bz2"):
        if lower.endswith(multi_ext):
            return path.name[: -len(multi_ext)]
    return path.stem


def _safe_extract_zip(archive_path: Path, dest_dir: Path) -> None:
    dest_resolved = dest_dir.resolve()
    with zipfile.ZipFile(archive_path, "r") as zf:
        for member in zf.infolist():
            target = (dest_dir / member.filename).resolve()
            if not str(target).startswith(str(dest_resolved) + os.sep) and target != dest_resolved:
                raise ValueError(f"Unsafe zip path: {member.filename}")
        zf.extractall(dest_dir)


def _safe_extract_tar(archive_path: Path, dest_dir: Path) -> None:
    dest_resolved = dest_dir.resolve()
    with tarfile.open(archive_path, "r:*") as tf:
        for member in tf.getmembers():
            target = (dest_dir / member.name).resolve()
            if not str(target).startswith(str(dest_resolved) + os.sep) and target != dest_resolved:
                raise ValueError(f"Unsafe tar path: {member.name}")
            if member.isdev() or member.isfifo():
                raise ValueError(f"Unsafe tar special file: {member.name}")
            if member.issym() or member.islnk():
                link_base = target.parent if member.issym() else dest_dir
                link_target = (link_base / member.linkname).resolve()
                if not str(link_target).startswith(str(dest_resolved) + os.sep) and link_target != dest_resolved:
                    raise ValueError(f"Unsafe tar link target: {member.name} -> {member.linkname}")
        if hasattr(tarfile, "data_filter"):
            tf.extractall(dest_dir, filter="data")
        else:
            tf.extractall(dest_dir)


def extract_archive(archive_path: Path) -> Path | None:
    """Auto-extract supported archives into a sibling subfolder."""
    lower = archive_path.name.lower()
    if not lower.endswith(ARCHIVE_SUFFIXES):
        return None
    dest_dir = archive_path.parent / _archive_stem(archive_path)
    dest_dir.mkdir(parents=True, exist_ok=True)

    if lower.endswith(".zip"):
        try:
            _safe_extract_zip(archive_path, dest_dir)
            return dest_dir
        except ValueError:
            raise
        except Exception:
            if shutil.which("unzip"):
                subprocess.run(
                    ["unzip", "-o", "-P", "", str(archive_path), "-d", str(dest_dir)],
                    check=True,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                    timeout=300,
                )
                return dest_dir
            raise

    if lower.endswith((".tar.gz", ".tgz", ".tar.xz", ".txz", ".tar.bz2", ".tbz2")):
        _safe_extract_tar(archive_path, dest_dir)
        return dest_dir

    sevenz = find_7z()
    if lower.endswith(".7z") and sevenz:
        subprocess.run(
            [sevenz, "x", "-y", "-p", f"-o{dest_dir}", str(archive_path)],
            check=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            timeout=300,
        )
        return dest_dir

    if lower.endswith(".rar"):
        unrar = find_unrar()
        if unrar:
            try:
                if Path(unrar).name == "unrar-free":
                    rar_cmd = [unrar, "-x", "-f", str(archive_path), str(dest_dir)]
                else:
                    rar_cmd = [unrar, "x", "-o+", "-p-", str(archive_path), str(dest_dir) + os.sep]
                subprocess.run(
                    rar_cmd,
                    check=True,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                    timeout=300,
                )
                return dest_dir
            except subprocess.CalledProcessError:
                if not sevenz:
                    raise
        if sevenz:
            subprocess.run(
                [sevenz, "x", "-y", "-p", f"-o{dest_dir}", str(archive_path)],
                check=True,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                timeout=300,
            )
            return dest_dir

    return None


def compute_file_sha256(file_path: Path) -> str:
    """Compute SHA-256 hex digest of a file in 1 MiB streaming blocks."""
    digest = hashlib.sha256()
    with open(file_path, "rb") as fp:
        while True:
            block = fp.read(1024 * 1024)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


class DownloadManager:
    """Schedules and executes concurrent HTTP, FTP, Data-URI, and yt-dlp downloads."""

    def __init__(
        self,
        db: Database,
        settings: AppSettings,
        on_update: Callable[[dict[str, Any]], None] | None = None,
        on_notify: Callable[[str, str], None] | None = None,
    ) -> None:
        self.db = db
        self.settings = settings
        self._on_update = on_update
        self._on_notify = on_notify

        self._lock = threading.RLock()
        self._items: dict[str, DownloadItem] = {}
        for item in self.db.get_all_downloads():
            self._items[item.id] = item

        self._active_threads: dict[str, threading.Thread] = {}
        self._pause_flags: dict[str, threading.Event] = {}
        self._cancel_flags: dict[str, threading.Event] = {}
        self._active_part_paths: dict[str, Path] = {}
        self._webkit_cancels: dict[str, Callable[[], None]] = {}
        self._webkit_last_persist: dict[str, float] = {}
        self._backend_lock = threading.Lock()

        self._limiter = TokenBucketLimiter(settings.speed_limit_kbps)
        self.quotas = QuotaTracker(db)
        self.torrent_rpc = create_torrent_backend(settings.torrent_engine)
        self._single_conn_hosts: set[str] = set()
        self._speed_history: list[float] = [0.0] * 60
        self._peak_speed_bps: float = 0.0
        self._stop_manager = threading.Event()
        self._last_broadcast = 0.0

        self._scheduler_thread = threading.Thread(
            target=self._scheduler_loop, name="aether-scheduler", daemon=True
        )
        self._scheduler_thread.start()

    def set_callbacks(
        self,
        on_update: Callable[[dict[str, Any]], None] | None,
        on_notify: Callable[[str, str], None] | None = None,
    ) -> None:
        self._on_update = on_update
        self._on_notify = on_notify

    def _reserved_filenames(self, save_dir: Path, exclude_id: str) -> set[str]:
        """Return lowercased filenames already owned by other items in save_dir."""
        target_dir = str(save_dir.resolve()) if save_dir.exists() else str(save_dir)
        reserved: set[str] = set()
        with self._lock:
            for did, it in self._items.items():
                if did == exclude_id or not it.filename:
                    continue
                it_dir = str(Path(it.save_dir).resolve()) if Path(it.save_dir).exists() else str(it.save_dir)
                if it_dir == target_dir:
                    reserved.add(it.filename.lower())
        return reserved

    def _has_active_torrents(self, exclude_id: str | None = None) -> bool:
        with self._lock:
            return any(
                it.id != exclude_id and it.engine == "torrent" and it.status in ("downloading", "seeding")
                for it in self._items.values()
            )

    def _sync_torrent_backend(self, exclude_id: str | None = None) -> None:
        """Switch BitTorrent backend cleanly when user preference changes and no other torrent is active."""
        with self._backend_lock:
            with self._lock:
                preferred = self.settings.torrent_engine
                if self._has_active_torrents(exclude_id=exclude_id):
                    return
            desired = resolve_torrent_engine_id(preferred)
            current_id = getattr(self.torrent_rpc, "engine_id", "")
            if desired not in ("", "none") and desired != current_id:
                try:
                    self.torrent_rpc.shutdown()
                except Exception:
                    pass
                self.torrent_rpc = create_torrent_backend(preferred)

    def update_settings(self, settings: AppSettings) -> None:
        with self._lock:
            self.settings = settings
            self._limiter.set_limit_kbps(settings.speed_limit_kbps)
        self._sync_torrent_backend()
        self.torrent_rpc.update_global_limits(
            settings.speed_limit_kbps,
            settings.torrent_upload_limit_kbps,
            max_peers=settings.torrent_max_peers,
        )

    def _record_zero_if_idle(self) -> None:
        """Append an immediate 0.0 throughput sample when all active transfers stop."""
        with self._lock:
            total_speed = sum(
                i.speed_bps for i in self._items.values() if i.status == "downloading"
            )
            if total_speed <= 0.0 and self._speed_history and self._speed_history[-1] > 0.0:
                self._speed_history.append(0.0)
                if len(self._speed_history) > 60:
                    self._speed_history.pop(0)

    def get_snapshot(self) -> dict[str, Any]:
        with self._lock:
            ordered = sorted(
                self._items.values(),
                key=lambda x: (x.priority, x.created_at),
                reverse=True,
            )
            total_speed = sum(
                item.speed_bps for item in ordered if item.status == "downloading"
            )
            if total_speed > self._peak_speed_bps:
                self._peak_speed_bps = total_speed
            active_count = sum(
                1 for item in ordered if item.status in ("downloading", "extracting", "seeding")
            )
            queued_count = sum(1 for item in ordered if item.status == "queued")
            downloads_list = [item.to_dict() for item in ordered]
            speed_hist = list(self._speed_history)
            peak_speed = self._peak_speed_bps
        return {
            "downloads": downloads_list,
            "total_speed_bps": total_speed,
            "peak_speed_bps": peak_speed,
            "active_count": active_count,
            "queued_count": queued_count,
            "speed_history": speed_hist,
            "quotas": self.quotas.get_snapshot(),
        }

    def _emit_update(self, force: bool = False) -> None:
        now = time.monotonic()
        if not force and (now - self._last_broadcast) < 0.22:
            return
        self._last_broadcast = now
        if self._on_update:
            try:
                self._on_update(self.get_snapshot())
            except Exception:
                pass

    def enqueue_items(self, items: list[DownloadItem]) -> list[DownloadItem]:
        with self._lock:
            for item in items:
                self._items[item.id] = item
                self.db.upsert_download(item)
        self._emit_update(force=True)
        return items

    def move_to_top(self, download_id: str) -> None:
        """Promote a download to highest priority."""
        with self._lock:
            item = self._items.get(download_id)
            if not item:
                return
            max_prio = max((i.priority for i in self._items.values()), default=0)
            item.priority = max_prio + 1
            self.db.upsert_download(item)
        self._emit_update(force=True)

    def force_start(self, download_id: str) -> None:
        """Start a download immediately regardless of max_concurrent slots."""
        with self._lock:
            item = self._items.get(download_id)
            if not item or item.status in ("downloading", "extracting", "seeding", "completed"):
                return
            if download_id in self._active_threads and self._active_threads[download_id].is_alive():
                return
            max_prio = max((i.priority for i in self._items.values()), default=0)
            item.priority = max_prio + 1
            pause_ev = threading.Event()
            cancel_ev = threading.Event()
            self._pause_flags[item.id] = pause_ev
            self._cancel_flags[item.id] = cancel_ev
            item.status = "downloading"
            item.error = ""
            item.quota_reset_at = 0.0
            self.db.upsert_download(item)
            worker = threading.Thread(
                target=self._run_worker,
                args=(item.id, pause_ev, cancel_ev),
                name=f"aether-dl-force-{item.id}",
                daemon=True,
            )
            self._active_threads[item.id] = worker
            worker.start()
        self._emit_update(force=True)

    def compute_sha256(self, download_id: str) -> str:
        """Compute and persist SHA-256 hash of a completed download file."""
        with self._lock:
            item = self._items.get(download_id)
            if not item:
                raise ValueError("Download not found")
            file_path = Path(item.save_dir) / item.filename

        if not file_path.exists():
            raise FileNotFoundError(f"File not found on disk: {file_path}")

        digest = compute_file_sha256(file_path)
        with self._lock:
            item = self._items.get(download_id)
            if item:
                item.sha256 = digest
                self.db.upsert_download(item)
        self._emit_update(force=True)
        return digest

    def pause(self, download_id: str) -> None:
        torrent_gid = ""
        wk_cancel: Callable[[], None] | None = None
        with self._lock:
            item = self._items.get(download_id)
            if not item:
                return
            if download_id in self._pause_flags:
                self._pause_flags[download_id].set()
            wk_cancel = self._webkit_cancels.pop(download_id, None)
            if item.torrent_gid:
                torrent_gid = item.torrent_gid
            if item.status in ("queued", "downloading", "seeding"):
                item.status = "paused"
                item.speed_bps = 0.0
                item.upload_bps = 0.0
                item.eta_seconds = 0
                if wk_cancel is not None:
                    item.error = "Browser stream paused (use Verify in App to re-capture)"
                self.db.upsert_download(item)
        if wk_cancel:
            try:
                wk_cancel()
            except Exception:
                pass
        if torrent_gid:
            self.torrent_rpc.pause(torrent_gid)
        self._record_zero_if_idle()
        self._emit_update(force=True)

    def stop_seeding(self, download_id: str) -> None:
        """Finish a seeding BitTorrent download cleanly without deleting downloaded files."""
        torrent_gid = ""
        with self._lock:
            item = self._items.get(download_id)
            if not item or item.status != "seeding":
                return
            if download_id in self._cancel_flags:
                self._cancel_flags[download_id].set()
            torrent_gid = item.torrent_gid
            item.torrent_gid = ""
            item.status = "completed"
            item.speed_bps = 0.0
            item.upload_bps = 0.0
            item.eta_seconds = 0
            item.completed_at = item.completed_at or time.time()
            self.db.upsert_download(item)
        if torrent_gid:
            self.torrent_rpc.remove(torrent_gid)
        self._record_zero_if_idle()
        self._emit_update(force=True)

    def resume(self, download_id: str) -> None:
        with self._lock:
            item = self._items.get(download_id)
            if not item:
                return
            if item.status in ("paused", "failed"):
                item.status = "queued"
                item.error = ""
                item.quota_reset_at = 0.0
                item.speed_bps = 0.0
                item.upload_bps = 0.0
                item.eta_seconds = 0
                self.db.upsert_download(item)
        self._emit_update(force=True)

    def retry(self, download_id: str) -> None:
        with self._lock:
            item = self._items.get(download_id)
            if not item or item.status in ("downloading", "extracting", "seeding"):
                return
            was_failed = item.status == "failed"
            item.status = "queued"
            item.error = ""
            item.quota_reset_at = 0.0
            item.speed_bps = 0.0
            item.upload_bps = 0.0
            item.eta_seconds = 0
            if was_failed and not item.chunks:
                item.downloaded_bytes = 0
            self.db.upsert_download(item)
        self._emit_update(force=True)

    def remove(self, download_id: str, delete_file: bool = False) -> None:
        target_path: Path | None = None
        part_path: Path | None = None
        torrent_gid = ""
        wk_cancel: Callable[[], None] | None = None
        with self._lock:
            item = self._items.get(download_id)
            if not item:
                return
            if download_id in self._cancel_flags:
                self._cancel_flags[download_id].set()
            if download_id in self._pause_flags:
                self._pause_flags[download_id].set()
            wk_cancel = self._webkit_cancels.pop(download_id, None)
            torrent_gid = item.torrent_gid
            safe_fn = (item.filename or "").strip()
            save_root = Path(item.save_dir)
            if safe_fn and safe_fn not in (".", ".."):
                target_path = save_root / safe_fn
                part_path = self._active_part_paths.pop(download_id, None) or Path(f"{target_path}.aetherpart")
            else:
                target_path = None
                part_path = self._active_part_paths.pop(download_id, None)
            del self._items[download_id]
            self.db.delete_download(download_id)

        if wk_cancel:
            try:
                wk_cancel()
            except Exception:
                pass
        if torrent_gid:
            self.torrent_rpc.remove(torrent_gid)
        if part_path and part_path.exists():
            try:
                part_path.unlink()
            except OSError:
                pass
        if delete_file and target_path and target_path.exists():
            try:
                root_res = save_root.resolve()
                tgt_res = target_path.resolve()
                if tgt_res != root_res and tgt_res.is_relative_to(root_res):
                    if target_path.is_dir():
                        shutil.rmtree(target_path, ignore_errors=True)
                    else:
                        target_path.unlink()
            except OSError:
                pass
        self._record_zero_if_idle()
        self._emit_update(force=True)

    def start_all(self) -> None:
        with self._lock:
            for item in self._items.values():
                if (item.status in ("failed", "paused")) and item.engine != "webkit":
                    item.status = "queued"
                    item.error = ""
                    item.quota_reset_at = 0.0
                    self.db.upsert_download(item)
        self._emit_update(force=True)

    def retry_failed(self) -> int:
        """Re-queue all failed non-webkit downloads and return how many were requeued."""
        count = 0
        with self._lock:
            for item in self._items.values():
                if item.status == "failed" and item.engine != "webkit":
                    item.status = "queued"
                    item.error = ""
                    item.quota_reset_at = 0.0
                    item.speed_bps = 0.0
                    item.upload_bps = 0.0
                    item.eta_seconds = 0
                    if not item.chunks:
                        item.downloaded_bytes = 0
                    self.db.upsert_download(item)
                    count += 1
        if count:
            self._emit_update(force=True)
        return count

    def pause_all(self) -> None:
        wk_cancels: list[Callable[[], None]] = []
        torrent_gids: list[str] = []
        with self._lock:
            for did, item in list(self._items.items()):
                if did in self._pause_flags:
                    self._pause_flags[did].set()
                wk_cb = self._webkit_cancels.pop(did, None)
                if wk_cb:
                    wk_cancels.append(wk_cb)
                if item.torrent_gid:
                    torrent_gids.append(item.torrent_gid)
                if item.status in ("queued", "downloading", "seeding"):
                    item.status = "paused"
                    item.speed_bps = 0.0
                    item.upload_bps = 0.0
                    item.eta_seconds = 0
                    self.db.upsert_download(item)
        for wk_cb in wk_cancels:
            try:
                wk_cb()
            except Exception:
                pass
        for tgid in torrent_gids:
            self.torrent_rpc.pause(tgid)
        self._record_zero_if_idle()
        self._emit_update(force=True)

    # ---------------- WebKit Fallback Transfer Hooks ----------------

    def register_webkit_download(
        self,
        item: DownloadItem,
        cancel_cb: Callable[[], None],
    ) -> DownloadItem:
        """Register an active WebKitGTK Download stream directly into the transfer queue."""
        save_dir = Path(item.save_dir or self.settings.download_dir)
        save_dir.mkdir(parents=True, exist_ok=True)
        unique_target = _unique_target_path(save_dir, item.filename)
        item.save_dir = str(save_dir)
        item.filename = unique_target.name
        item.engine = "webkit"
        item.status = "downloading"
        item.error = ""
        item.speed_bps = 0.0
        item.eta_seconds = 0
        with self._lock:
            self._items[item.id] = item
            self._webkit_cancels[item.id] = cancel_cb
            self._webkit_last_persist[item.id] = time.monotonic()
            self.db.upsert_download(item)
        self._emit_update(force=True)
        return item

    def update_webkit_progress(
        self,
        download_id: str,
        downloaded_bytes: int,
        total_bytes: int,
        speed_bps: float,
    ) -> None:
        now = time.monotonic()
        with self._lock:
            item = self._items.get(download_id)
            if not item or item.status != "downloading":
                return
            item.downloaded_bytes = max(0, int(downloaded_bytes))
            if total_bytes > 0:
                item.total_bytes = int(total_bytes)
            item.speed_bps = max(0.0, float(speed_bps))
            rem = max(0, item.total_bytes - item.downloaded_bytes)
            item.eta_seconds = int(rem / item.speed_bps) if (item.total_bytes > 0 and item.speed_bps > 1) else 0
            last_map = getattr(self, "_webkit_last_persist", None)
            if last_map is None:
                last_map = {}
                self._webkit_last_persist = last_map
            if now - last_map.get(download_id, 0.0) >= 1.5:
                last_map[download_id] = now
                self.db.upsert_download(item)
        self._emit_update()

    def finish_webkit_download(
        self,
        download_id: str,
        part_path: Path,
        target_path: Path,
    ) -> None:
        """Promote a finished WebKit .aetherpart file, record quota, and run optional extraction."""
        do_extract = False
        host_key = ""
        notify_msg: tuple[str, str] | None = None
        final_target = target_path

        with self._lock:
            self._webkit_cancels.pop(download_id, None)
            if hasattr(self, "_webkit_last_persist"):
                self._webkit_last_persist.pop(download_id, None)
            item = self._items.get(download_id)
            if not item:
                if part_path.exists():
                    try:
                        part_path.unlink()
                    except OSError:
                        pass
                return
            if part_path.exists():
                if final_target.exists() and part_path.resolve() != final_target.resolve():
                    final_target = _unique_target_path(final_target.parent, final_target.name)
                try:
                    os.replace(part_path, final_target)
                except OSError:
                    shutil.move(str(part_path), str(final_target))
                actual_size = final_target.stat().st_size
            elif final_target.exists():
                actual_size = final_target.stat().st_size
            else:
                actual_size = item.downloaded_bytes

            item.filename = final_target.name
            item.total_bytes = max(item.total_bytes, actual_size)
            item.downloaded_bytes = item.total_bytes
            item.speed_bps = 0.0
            item.eta_seconds = 0
            host_key = item.host_key
            do_extract = bool(item.auto_extract) and final_target.name.lower().endswith(ARCHIVE_SUFFIXES)
            if do_extract:
                item.status = "extracting"
            else:
                item.status = "completed"
                item.completed_at = time.time()
                notify_msg = ("Download Completed", f"{item.filename} is ready in {item.save_dir}")
            self.db.upsert_download(item)

        if host_key and actual_size > 0:
            self.quotas.record_transfer(host_key, actual_size)

        if do_extract:
            self._record_zero_if_idle()
            self._emit_update(force=True)

            def _extract_worker() -> None:
                try:
                    extract_archive(final_target)
                    with self._lock:
                        it = self._items.get(download_id)
                        if it:
                            it.status = "completed"
                            it.completed_at = time.time()
                            self.db.upsert_download(it)
                            if self._on_notify and self.settings.notifications:
                                self._on_notify("Download Completed", f"{it.filename} is ready in {it.save_dir}")
                except Exception as exc:
                    with self._lock:
                        it = self._items.get(download_id)
                        if it:
                            it.status = "failed"
                            it.error = str(exc)[:300]
                            self.db.upsert_download(it)
                finally:
                    self._record_zero_if_idle()
                    self._emit_update(force=True)

            threading.Thread(target=_extract_worker, name=f"aether-wk-ext-{download_id}", daemon=True).start()
            return

        if notify_msg and self._on_notify and self.settings.notifications:
            self._on_notify(*notify_msg)
        self._record_zero_if_idle()
        self._emit_update(force=True)

    def fail_webkit_download(self, download_id: str, error: str) -> None:
        with self._lock:
            self._webkit_cancels.pop(download_id, None)
            if hasattr(self, "_webkit_last_persist"):
                self._webkit_last_persist.pop(download_id, None)
            item = self._items.get(download_id)
            if not item or item.status in ("paused", "completed"):
                return
            item.status = "failed"
            item.speed_bps = 0.0
            item.eta_seconds = 0
            item.error = str(error)[:300]
            self.db.upsert_download(item)
            if self._on_notify and self.settings.notifications:
                self._on_notify("Download Failed", f"{item.filename}: {item.error}")
        self._record_zero_if_idle()
        self._emit_update(force=True)

    def clear_completed(self) -> None:
        with self._lock:
            removed_ids = self.db.clear_completed_downloads()
            for did in removed_ids:
                self._items.pop(did, None)
        self._emit_update(force=True)

    def shutdown(self) -> None:
        self.pause_all()
        self._stop_manager.set()
        if self._scheduler_thread.is_alive():
            self._scheduler_thread.join(timeout=1.5)
        with self._lock:
            threads = list(self._active_threads.values())
        for t in threads:
            t.join(timeout=2.0)
        self.torrent_rpc.shutdown()

    def _scheduler_loop(self) -> None:
        last_sample = time.monotonic()
        while not self._stop_manager.is_set():
            started_any = False
            with self._lock:
                finished = [did for did, t in self._active_threads.items() if not t.is_alive()]
                for did in finished:
                    self._active_threads.pop(did, None)
                    self._pause_flags.pop(did, None)
                    self._cancel_flags.pop(did, None)

                # Auto-resume quota-paused downloads once their cooldown timer expires
                now_wall = time.time()
                if self.settings.quota_auto_resume:
                    for qitem in self._items.values():
                        if qitem.status == "paused" and 0.0 < qitem.quota_reset_at <= now_wall:
                            if qitem.host_key:
                                self.quotas.clear_cooldown(qitem.host_key)
                            qitem.status = "queued"
                            qitem.quota_reset_at = 0.0
                            qitem.error = ""
                            self.db.upsert_download(qitem)
                            started_any = True

                active_count = len(self._active_threads)
                slots = max(0, self.settings.max_concurrent - active_count)
                if slots > 0:
                    queued = sorted(
                        (
                            i
                            for i in self._items.values()
                            if i.status == "queued"
                            and i.id not in self._active_threads
                            and not (i.host_key and self.quotas.get_active_cooldown(i.host_key) > 0.0)
                        ),
                        key=lambda x: (-x.priority, x.created_at),
                    )
                    for item in queued[:slots]:
                        pause_ev = threading.Event()
                        cancel_ev = threading.Event()
                        self._pause_flags[item.id] = pause_ev
                        self._cancel_flags[item.id] = cancel_ev
                        item.status = "downloading"
                        item.error = ""
                        item.quota_reset_at = 0.0
                        self.db.upsert_download(item)
                        worker = threading.Thread(
                            target=self._run_worker,
                            args=(item.id, pause_ev, cancel_ev),
                            name=f"aether-dl-{item.id}",
                            daemon=True,
                        )
                        self._active_threads[item.id] = worker
                        worker.start()
                        started_any = True

                now = time.monotonic()
                if now - last_sample >= 0.5:
                    last_sample = now
                    total_speed = sum(
                        i.speed_bps
                        for i in self._items.values()
                        if i.status == "downloading"
                    )
                    if total_speed > self._peak_speed_bps:
                        self._peak_speed_bps = total_speed
                    self._speed_history.append(total_speed)
                    if len(self._speed_history) > 60:
                        self._speed_history.pop(0)
                    has_active = any(
                        i.status in ("downloading", "extracting", "seeding")
                        for i in self._items.values()
                    )
                    graph_draining = any(v > 0.0 for v in self._speed_history)
                else:
                    has_active = False
                    graph_draining = False

            if started_any or has_active or graph_draining:
                self._emit_update(force=started_any)
            time.sleep(0.25)

    def _run_worker(
        self,
        download_id: str,
        pause_ev: threading.Event,
        cancel_ev: threading.Event,
    ) -> None:
        with self._lock:
            item = self._items.get(download_id)
            if not item:
                return
            engine = item.engine
            raw_url = item.url

        # Auto-detect protocol if legacy row had engine='http'
        low_url = raw_url.lower()
        if low_url.startswith("data:"):
            engine = "data"
        elif low_url.startswith(("ftp://", "ftps://")):
            engine = "ftp"
        elif low_url.startswith("magnet:"):
            engine = "torrent"

        try:
            if engine == "data":
                final_path = self._download_data_uri(download_id, pause_ev, cancel_ev)
            elif engine == "ftp":
                final_path = self._download_ftp(download_id, pause_ev, cancel_ev)
            elif engine == "mega":
                final_path = self._download_mega(download_id, pause_ev, cancel_ev)
            elif engine == "torrent":
                final_path = self._download_torrent(download_id, pause_ev, cancel_ev)
            elif engine == "ytdlp" and yt_dlp is not None:
                final_path = self._download_ytdlp(download_id, pause_ev, cancel_ev)
            else:
                try:
                    final_path = self._download_http(download_id, pause_ev, cancel_ev)
                except _PermanentHttpError as pexc:
                    if engine == "webkit":
                        raise RuntimeError(
                            "Temporary browser download link expired — click 'Verify in App' to re-capture."
                        ) from pexc
                    raise

            if cancel_ev.is_set():
                return
            if pause_ev.is_set() or self._stop_manager.is_set():
                raise _DownloadPaused()

            # Optional archive auto-extraction
            with self._lock:
                item = self._items.get(download_id)
                do_extract = bool(item and item.auto_extract)
            if do_extract and final_path and final_path.name.lower().endswith(ARCHIVE_SUFFIXES):
                with self._lock:
                    item = self._items.get(download_id)
                    if item and self._pause_flags.get(download_id) is pause_ev:
                        item.status = "extracting"
                        item.speed_bps = 0.0
                        item.eta_seconds = 0
                        self.db.upsert_download(item)
                self._emit_update(force=True)
                extract_archive(final_path)

            with self._lock:
                item = self._items.get(download_id)
                if item and not cancel_ev.is_set() and self._pause_flags.get(download_id) is pause_ev:
                    item.status = "completed"
                    item.speed_bps = 0.0
                    item.upload_bps = 0.0
                    item.eta_seconds = 0
                    item.completed_at = time.time()
                    if final_path and final_path.exists():
                        actual_size = final_path.stat().st_size
                        item.total_bytes = max(item.total_bytes, actual_size)
                        item.downloaded_bytes = item.total_bytes
                        item.filename = final_path.name
                    self.db.upsert_download(item)
                    if self._on_notify and self.settings.notifications:
                        self._on_notify(
                            "Download Completed",
                            f"{item.filename} is ready in {item.save_dir}",
                        )
            self._emit_update(force=True)

        except _DownloadPaused:
            with self._lock:
                item = self._items.get(download_id)
                if (
                    item
                    and not cancel_ev.is_set()
                    and self._pause_flags.get(download_id) is pause_ev
                    and item.status != "queued"
                ):
                    item.status = "paused"
                    item.speed_bps = 0.0
                    item.upload_bps = 0.0
                    item.eta_seconds = 0
                    self.db.upsert_download(item)
            self._emit_update(force=True)

        except _QuotaCooldownError as qexc:
            reset_ts = self.quotas.set_cooldown(
                qexc.host_key,
                qexc.wait_seconds,
                reason=str(qexc),
                exact=qexc.exact,
            )
            with self._lock:
                item = self._items.get(download_id)
                if item and not cancel_ev.is_set() and self._pause_flags.get(download_id) is pause_ev:
                    item.status = "paused"
                    item.speed_bps = 0.0
                    item.upload_bps = 0.0
                    item.eta_seconds = 0
                    item.quota_reset_at = reset_ts
                    item.error = str(qexc)[:300]
                    self.db.upsert_download(item)
                    if self._on_notify and self.settings.notifications:
                        self._on_notify("Host Quota Reached", f"{item.filename}: {item.error}")
            self._emit_update(force=True)

        except _DownloadCancelled:
            with self._lock:
                still_exists = download_id in self._items
                tracked_part = self._active_part_paths.pop(download_id, None)
            if not still_exists and tracked_part and tracked_part.exists():
                try:
                    tracked_part.unlink()
                except OSError:
                    pass
            self._record_zero_if_idle()
            self._emit_update(force=True)
            return

        except Exception as exc:
            with self._lock:
                item = self._items.get(download_id)
                if item and not cancel_ev.is_set() and self._pause_flags.get(download_id) is pause_ev:
                    item.status = "failed"
                    item.speed_bps = 0.0
                    item.upload_bps = 0.0
                    item.eta_seconds = 0
                    item.error = str(exc)[:300]
                    self.db.upsert_download(item)
                    if self._on_notify and self.settings.notifications:
                        self._on_notify("Download Failed", f"{item.filename}: {item.error}")
            self._record_zero_if_idle()
            self._emit_update(force=True)
        finally:
            with self._lock:
                if self._pause_flags.get(download_id) is pause_ev:
                    self._active_part_paths.pop(download_id, None)
            self._record_zero_if_idle()

    def _download_data_uri(
        self,
        download_id: str,
        pause_ev: threading.Event,
        cancel_ev: threading.Event,
    ) -> Path:
        with self._lock:
            item = self._items[download_id]
            url = item.url
            save_dir = Path(item.save_dir)
            target_path = _unique_target_path(save_dir, item.filename)
            item.filename = target_path.name

        if cancel_ev.is_set():
            raise _DownloadCancelled()
        if pause_ev.is_set():
            raise _DownloadPaused()

        header, _, payload = url.partition(",")
        is_b64 = ";base64" in header.lower()
        raw = base64.b64decode(payload) if is_b64 else unquote(payload).encode("utf-8")
        target_path.write_bytes(raw)
        with self._lock:
            it = self._items.get(download_id)
            if it:
                it.total_bytes = len(raw)
                it.downloaded_bytes = len(raw)
                self.db.upsert_download(it)
        return target_path

    def _download_mega(
        self,
        download_id: str,
        pause_ev: threading.Event,
        cancel_ev: threading.Event,
    ) -> Path:
        with self._lock:
            item = self._items[download_id]
            orig_url = item.url
            resolved_url = item.resolved_url or ""
            save_dir = Path(item.save_dir)
            save_dir.mkdir(parents=True, exist_ok=True)
            part_candidate = save_dir / f"{item.filename}.aetherpart"
            reserved = self._reserved_filenames(save_dir, download_id)
            can_resume = part_candidate.exists() and (item.downloaded_bytes > 0) and (item.filename.lower() not in reserved)
            if can_resume:
                target_path = save_dir / item.filename
            else:
                target_path = _unique_target_path(save_dir, item.filename, reserved=reserved)
                item.filename = target_path.name
                self.db.upsert_download(item)
            part_path = Path(f"{target_path}.aetherpart")
            self._active_part_paths[download_id] = part_path
            if not item.host_key:
                item.host_key = "mega"

        def should_stop() -> bool:
            return pause_ev.is_set() or cancel_ev.is_set() or self._stop_manager.is_set()

        # Resolve initial node metadata only if resolved_url is empty
        if not resolved_url:
            resolved_items = resolve_mega_url(orig_url)
            if not resolved_items:
                raise RuntimeError("Could not resolve MEGA download link")
            chosen = next((x for x in resolved_items if x.filename == target_path.name), resolved_items[0])
            if chosen.status == "error":
                raise RuntimeError(chosen.error or "MEGA link error")
            resolved_url = chosen.resolved_url
            if chosen.url:
                orig_url = chosen.url
            with self._lock:
                it = self._items.get(download_id)
                if it:
                    if chosen.url:
                        it.url = chosen.url
                    it.resolved_url = resolved_url
                    if chosen.size_bytes > 0 and it.total_bytes == 0:
                        it.total_bytes = chosen.size_bytes
                    it.supports_range = True
                    self.db.upsert_download(it)

        speed_window: list[tuple[float, int]] = []
        last_persist = [time.monotonic()]
        quota_buf = [0]
        last_written = [part_path.stat().st_size if part_path.exists() else 0]

        def on_chunk(written: int, total_bytes: int) -> None:
            delta = max(0, written - last_written[0])
            last_written[0] = written
            if delta > 0:
                quota_buf[0] += delta
                if quota_buf[0] >= 524288:
                    self.quotas.record_transfer("mega", quota_buf[0])
                    quota_buf[0] = 0
            now = time.monotonic()
            speed_window.append((now, delta))
            cutoff = now - 2.0
            while speed_window and speed_window[0][0] < cutoff:
                speed_window.pop(0)
            bps = sum(b for _, b in speed_window) / 2.0
            eta = int((total_bytes - written) / bps) if (total_bytes > written and bps > 1) else 0
            with self._lock:
                it = self._items.get(download_id)
                if it:
                    it.downloaded_bytes = written
                    if total_bytes > 0:
                        it.total_bytes = total_bytes
                    it.speed_bps = bps
                    it.eta_seconds = eta
                    if now - last_persist[0] >= 1.5:
                        last_persist[0] = now
                        self.db.upsert_download(it)
            self._emit_update()

        try:
            stream_mega_file(
                orig_url,
                resolved_url,
                part_path,
                consume_rate=self._limiter.consume,
                should_stop=should_stop,
                on_chunk=on_chunk,
            )
        except MegaQuotaExceeded as exc:
            raise _QuotaCooldownError(exc.wait_seconds, "mega", str(exc), exact=True) from exc
        finally:
            if quota_buf[0] > 0:
                self.quotas.record_transfer("mega", quota_buf[0])
                quota_buf[0] = 0

        if cancel_ev.is_set():
            raise _DownloadCancelled()
        if pause_ev.is_set() or self._stop_manager.is_set():
            raise _DownloadPaused()
        if part_path.exists():
            os.replace(part_path, target_path)
        return target_path

    def _download_torrent(
        self,
        download_id: str,
        pause_ev: threading.Event,
        cancel_ev: threading.Event,
    ) -> Path:
        if not has_torrent_engine():
            raise RuntimeError(
                "No BitTorrent engine found. Install libtorrent-rasterbar (python3-libtorrent), "
                "qbittorrent-nox, transmission-daemon, rtorrent (libtorrent-rakshasa), or aria2."
            )
        self._sync_torrent_backend(exclude_id=download_id)

        with self._lock:
            item = self._items[download_id]
            orig_url = item.url
            resolved_url = item.resolved_url or item.url
            save_dir = Path(item.save_dir)
            save_dir.mkdir(parents=True, exist_ok=True)
            gid = item.torrent_gid

        self.torrent_rpc.ensure_running(
            dl_limit_kbps=self.settings.speed_limit_kbps,
            ul_limit_kbps=self.settings.torrent_upload_limit_kbps,
            seed_ratio=self.settings.torrent_seed_ratio,
            seed_time_mins=self.settings.torrent_seed_time_mins,
            max_peers=self.settings.torrent_max_peers,
            listen_port=self.settings.torrent_listen_port,
            enable_dht=self.settings.torrent_enable_dht,
            require_encryption=self.settings.torrent_require_encryption,
            sequential=self.settings.torrent_sequential,
        )

        # Resume existing gid or enqueue magnet / torrent base64 into aria2c
        if gid:
            try:
                st = self.torrent_rpc.tell_status(gid)
                st_state = st.get("status")
                if st_state in ("error", "removed"):
                    gid = ""
                elif st_state == "complete" and st.get("followedBy"):
                    gid = str(st["followedBy"][0])
                    with self._lock:
                        it = self._items.get(download_id)
                        if it:
                            it.torrent_gid = gid
                            self.db.upsert_download(it)
                    st = self.torrent_rpc.tell_status(gid)
                    st_state = st.get("status")
                if gid and st_state == "paused":
                    self.torrent_rpc.unpause(gid)
            except Exception:
                gid = ""

        if not gid:
            b64_data = ""
            if resolved_url.startswith("torrent-b64://"):
                b64_data = resolved_url[len("torrent-b64://"):]
            elif resolved_url.startswith("torrent_b64:"):
                b64_data = resolved_url[len("torrent_b64:"):]
            if b64_data:
                gid = self.torrent_rpc.add_torrent_b64(
                    b64_data,
                    str(save_dir),
                    sequential=self.settings.torrent_sequential,
                )
            else:
                magnet = orig_url if orig_url.lower().startswith("magnet:") else resolved_url
                gid = self.torrent_rpc.add_magnet(
                    magnet,
                    str(save_dir),
                    sequential=self.settings.torrent_sequential,
                )
            with self._lock:
                it = self._items.get(download_id)
                if it:
                    it.torrent_gid = gid
                    self.db.upsert_download(it)

        last_persist = time.monotonic()
        seeding_started_at: float | None = None
        final_name = ""
        while not self._stop_manager.is_set():
            if cancel_ev.is_set():
                self.torrent_rpc.remove(gid)
                raise _DownloadCancelled()
            if pause_ev.is_set():
                self.torrent_rpc.pause(gid)
                raise _DownloadPaused()

            try:
                st = self.torrent_rpc.tell_status(gid)
            except Exception as exc:
                eng_name = getattr(self.torrent_rpc, "engine_id", "torrent") or "torrent"
                raise RuntimeError(f"{eng_name} RPC error: {exc}") from exc

            a_status = str(st.get("status") or "")
            # Once metadata arrives for a magnet link, aria2c may follow with a real content GID
            followed_by = st.get("followedBy") or []
            if a_status in ("complete", "removed") and followed_by:
                gid = str(followed_by[0])
                with self._lock:
                    it = self._items.get(download_id)
                    if it:
                        it.torrent_gid = gid
                        self.db.upsert_download(it)
                time.sleep(0.25)
                continue

            if a_status == "error":
                raise RuntimeError(str(st.get("errorMessage") or "BitTorrent download error"))
            if a_status == "removed":
                raise _DownloadCancelled()

            done = int(st.get("completedLength") or 0)
            total = int(st.get("totalLength") or 0)
            dl_bps = float(st.get("downloadSpeed") or 0)
            ul_bps = float(st.get("uploadSpeed") or 0)
            ul_bytes = int(st.get("uploadLength") or 0)
            seeders = int(st.get("numSeeders") or 0)
            peers = int(st.get("connections") or 0)
            ratio = round(ul_bytes / total, 2) if total > 0 else 0.0
            eta = int((total - done) / dl_bps) if (total > done and dl_bps > 1) else 0

            bt_info = (st.get("bittorrent") or {}).get("info") or {}
            bt_name = str(bt_info.get("name") or "")
            if bt_name:
                final_name = sanitize_filename(bt_name)
            elif not final_name:
                files = st.get("files") or []
                if files and files[0].get("path"):
                    cand = Path(str(files[0]["path"])).name
                    if cand and not cand.startswith("[METADATA]"):
                        final_name = sanitize_filename(cand)

            now = time.monotonic()
            seeding_now = total > 0 and done >= total and a_status == "active"
            with self._lock:
                it = self._items.get(download_id)
                if it:
                    if final_name and (it.filename.startswith(("torrent-", "magnet_")) or bt_name):
                        it.filename = final_name
                    it.downloaded_bytes = done
                    if total > 0:
                        it.total_bytes = total
                    it.speed_bps = 0.0 if seeding_now else dl_bps
                    it.upload_bps = ul_bps
                    it.seeders = seeders
                    it.peers = peers
                    it.share_ratio = ratio
                    it.eta_seconds = 0 if seeding_now else eta
                    it.status = "seeding" if seeding_now else "downloading"
                    if now - last_persist >= 1.5:
                        last_persist = now
                        self.db.upsert_download(it)
            self._emit_update()

            if seeding_now:
                if seeding_started_at is None:
                    seeding_started_at = now
                target_ratio = float(self.settings.torrent_seed_ratio or 0.0)
                target_mins = int(self.settings.torrent_seed_time_mins or 0)
                seed_done = (
                    (target_ratio <= 0.0 and target_mins <= 0)
                    or (target_ratio > 0.0 and ratio >= target_ratio)
                    or (target_mins > 0 and (now - seeding_started_at) >= target_mins * 60.0)
                )
                if seed_done:
                    self.torrent_rpc.remove(gid)
                    with self._lock:
                        it = self._items.get(download_id)
                        if it:
                            it.torrent_gid = ""
                            self.db.upsert_download(it)
                    break
            else:
                seeding_started_at = None

            if a_status == "complete":
                self.torrent_rpc.remove(gid)
                with self._lock:
                    it = self._items.get(download_id)
                    if it:
                        it.torrent_gid = ""
                        self.db.upsert_download(it)
                break

            time.sleep(0.5)

        if pause_ev.is_set() or self._stop_manager.is_set():
            self.torrent_rpc.pause(gid)
            raise _DownloadPaused()
        if cancel_ev.is_set():
            self.torrent_rpc.remove(gid)
            raise _DownloadCancelled()

        with self._lock:
            it = self._items[download_id]
            return Path(it.save_dir) / (final_name or it.filename)

    def _download_ftp(
        self,
        download_id: str,
        pause_ev: threading.Event,
        cancel_ev: threading.Event,
    ) -> Path:
        with self._lock:
            item = self._items[download_id]
            url = item.resolved_url or item.url
            save_dir = Path(item.save_dir)
            save_dir.mkdir(parents=True, exist_ok=True)
            part_candidate = save_dir / f"{item.filename}.aetherpart"
            reserved = self._reserved_filenames(save_dir, download_id)
            can_resume = part_candidate.exists() and (item.downloaded_bytes > 0) and (item.filename.lower() not in reserved)
            if can_resume:
                target_path = save_dir / item.filename
            else:
                target_path = _unique_target_path(save_dir, item.filename, reserved=reserved)
                item.filename = target_path.name
                self.db.upsert_download(item)
            part_path = Path(f"{target_path}.aetherpart")
            self._active_part_paths[download_id] = part_path

        def should_stop() -> bool:
            return pause_ev.is_set() or cancel_ev.is_set() or self._stop_manager.is_set()

        parsed = urlparse(url)
        host = parsed.hostname or ""
        # ftplib.FTP_TLS uses Explicit FTPS (AUTH TLS on port 21)
        port = parsed.port or 21
        remote_path = unquote(parsed.path)
        existing = part_path.stat().st_size if part_path.exists() else 0

        ftp_cls = ftplib.FTP_TLS if parsed.scheme.lower() == "ftps" else ftplib.FTP
        ftp = ftp_cls()
        ftp.connect(host, port, timeout=20)
        try:
            ftp_user = unquote(parsed.username) if parsed.username else "anonymous"
            ftp_pass = unquote(parsed.password) if parsed.password else "anonymous@"
            ftp.login(ftp_user, ftp_pass)
            if isinstance(ftp, ftplib.FTP_TLS):
                ftp.prot_p()
            ftp.voidcmd("TYPE I")
            total_sz = 0
            try:
                sz = ftp.size(remote_path)
                if sz and sz > 0:
                    total_sz = int(sz)
            except Exception:
                pass

            mode = "ab" if existing > 0 else "wb"
            written = existing
            speed_window: list[tuple[float, int]] = []
            last_persist = time.monotonic()

            with open(part_path, mode) as fp:
                conn = ftp.transfercmd(f"RETR {remote_path}", rest=existing if existing > 0 else None)
                try:
                    while not should_stop():
                        data = conn.recv(65536)
                        if not data:
                            break
                        self._limiter.consume(len(data), should_stop)
                        if should_stop():
                            break
                        fp.write(data)
                        written += len(data)
                        now = time.monotonic()
                        speed_window.append((now, len(data)))
                        cutoff = now - 2.0
                        while speed_window and speed_window[0][0] < cutoff:
                            speed_window.pop(0)
                        bps = sum(b for _, b in speed_window) / 2.0
                        eta = int((total_sz - written) / bps) if (total_sz > written and bps > 1) else 0
                        with self._lock:
                            it = self._items.get(download_id)
                            if it:
                                it.downloaded_bytes = written
                                if total_sz > 0:
                                    it.total_bytes = total_sz
                                it.speed_bps = bps
                                it.eta_seconds = eta
                                if now - last_persist >= 1.5:
                                    last_persist = now
                                    self.db.upsert_download(it)
                        self._emit_update()
                finally:
                    conn.close()
        finally:
            try:
                ftp.close()
            except Exception:
                pass

        if cancel_ev.is_set():
            raise _DownloadCancelled()
        if pause_ev.is_set() or self._stop_manager.is_set():
            raise _DownloadPaused()
        if total_sz > 0 and written < total_sz:
            raise RuntimeError(f"Incomplete FTP stream ({written} / {total_sz} bytes received)")

        with self._lock:
            latest = self._items.get(download_id)
            if latest:
                target_path = Path(latest.save_dir) / latest.filename
        renamed_part = Path(f"{target_path}.aetherpart")
        src_part = renamed_part if renamed_part.exists() else part_path
        src_part.replace(target_path)
        return target_path

    def _http_headers(self, url: str, extra: dict[str, str] | None = None) -> dict[str, str]:
        headers = {"User-Agent": USER_AGENT}
        ref = origin_referer(url)
        if ref:
            headers["Referer"] = ref
        if extra:
            lower_map = {k.lower(): k for k in headers}
            for k, v in extra.items():
                prev = lower_map.get(k.lower())
                if prev and prev != k:
                    del headers[prev]
                headers[k] = v
                lower_map[k.lower()] = k
        return headers

    def _download_http(
        self,
        download_id: str,
        pause_ev: threading.Event,
        cancel_ev: threading.Event,
    ) -> Path:
        with self._lock:
            item = self._items[download_id]
            orig_url = item.url
            url = normalize_share_url(item.resolved_url or item.url)
            extra_headers = dict(item.extra_headers or {})
            save_dir = Path(item.save_dir)
            save_dir.mkdir(parents=True, exist_ok=True)
            reserved = self._reserved_filenames(save_dir, download_id)
            part_exists = Path(save_dir / f"{item.filename}.aetherpart").exists()
            resuming = (bool(item.chunks) or (part_exists and item.downloaded_bytes > 0)) and (
                item.filename.lower() not in reserved
            )
            if resuming:
                target_path = save_dir / item.filename
            else:
                target_path = _unique_target_path(save_dir, item.filename, reserved=reserved)
                item.filename = target_path.name
                self.db.upsert_download(item)
            part_path = Path(f"{target_path}.aetherpart")
            self._active_part_paths[download_id] = part_path
            desired_chunks = self.settings.chunks_per_download

        def should_stop() -> bool:
            return pause_ev.is_set() or cancel_ev.is_set() or self._stop_manager.is_set()

        cookie_jar = load_cookie_jar(self.settings.cookies_browser, self.settings.cookies_file)

        # Refresh host-specific direct URL & headers when an unresolved/stale host URL is queued
        skip_re_resolve = item.quality_label == "Debrid Direct" and url != orig_url
        if not resuming and not skip_re_resolve and is_file_host(orig_url) and (url == orig_url or not extra_headers):
            try:
                resolved_list = resolve_file_host(
                    orig_url,
                    debrid_provider=self.settings.debrid_provider,
                    debrid_api_key=self.settings.debrid_api_key,
                    cookies=cookie_jar,
                )
                if resolved_list:
                    first = resolved_list[0]
                    if first.status == "error":
                        raise RuntimeError(first.error or "Failed to resolve host download link")
                    if first.resolved_url:
                        url = first.resolved_url
                        extra_headers = dict(first.extra_headers or {})
                        with self._lock:
                            it = self._items.get(download_id)
                            if it:
                                it.resolved_url = url
                                it.extra_headers = extra_headers
                                if first.host_key:
                                    it.host_key = first.host_key
                                if first.size_bytes > 0 and it.total_bytes == 0:
                                    it.total_bytes = first.size_bytes
                                if first.supports_range:
                                    it.supports_range = True
                                self.db.upsert_download(it)
            except RuntimeError:
                raise
            except Exception:
                pass

        headers = self._http_headers(url, extra_headers)
        with httpx.Client(
            follow_redirects=True,
            timeout=httpx.Timeout(20.0, connect=10.0),
            headers=headers,
            cookies=cookie_jar,
        ) as client:
            pre_hk = item.host_key or host_key_from_url(orig_url) or host_key_from_url(url)
            eff_chunks_pre = self._effective_chunks_for_item(
                orig_url,
                url,
                pre_hk,
                desired_chunks,
                quality_label=item.quality_label,
                supports_range=item.supports_range,
            )
            skip_head_probe = (eff_chunks_pre <= 1) or (item.quality_label == "Captured" and not item.supports_range)
            if not item.chunks and not skip_head_probe and (item.total_bytes == 0 or not item.supports_range):
                try:
                    head = client.head(url)
                    if head.status_code in (403, 410) and is_file_host(orig_url) and url != orig_url:
                        refreshed = resolve_file_host(
                            orig_url,
                            debrid_provider=self.settings.debrid_provider,
                            debrid_api_key=self.settings.debrid_api_key,
                            cookies=cookie_jar,
                        )
                        if refreshed and refreshed[0].status == "ready" and refreshed[0].resolved_url:
                            url = refreshed[0].resolved_url
                            extra_headers = dict(refreshed[0].extra_headers or {})
                            with self._lock:
                                it = self._items.get(download_id)
                                if it:
                                    it.resolved_url = url
                                    it.extra_headers = extra_headers
                                    self.db.upsert_download(it)
                            head = client.head(url, headers=self._http_headers(url, extra_headers))
                    if head.status_code in (403, 405, 501):
                        range_hdrs = self._http_headers(url, extra_headers)
                        range_hdrs["Range"] = "bytes=0-0"
                        with client.stream("GET", url, headers=range_hdrs) as r:
                            self._apply_http_headers(download_id, r, save_dir, resuming)
                    else:
                        self._apply_http_headers(download_id, head, save_dir, resuming)
                except httpx.HTTPError:
                    pass

        with self._lock:
            item = self._items[download_id]
            url = normalize_share_url(item.resolved_url or item.url)
            extra_headers = dict(item.extra_headers or {})
            target_path = Path(item.save_dir) / item.filename
            part_path = Path(f"{target_path}.aetherpart")
            total_bytes = item.total_bytes
            supports_range = item.supports_range
            host_key = item.host_key or host_key_from_url(orig_url) or host_key_from_url(url)

        eff_chunks = self._effective_chunks_for_item(
            orig_url,
            url,
            host_key,
            desired_chunks,
            quality_label=item.quality_label,
            supports_range=supports_range,
        )
        use_multi_chunk = (
            supports_range
            and total_bytes >= CHUNK_THRESHOLD_BYTES
            and eff_chunks > 1
        )

        expect_file = bool(is_file_host(orig_url) or host_key) and not target_path.name.lower().endswith(
            (".html", ".htm", ".xhtml")
        )
        if use_multi_chunk:
            try:
                self._run_multi_chunk_http(
                    download_id,
                    url,
                    extra_headers,
                    part_path,
                    total_bytes,
                    eff_chunks,
                    pause_ev,
                    cancel_ev,
                    should_stop,
                    host_key=host_key,
                    cookies=cookie_jar,
                    expect_file=expect_file,
                )
            except _DownshiftToSingleStream:
                with self._lock:
                    it = self._items.get(download_id)
                    if it:
                        it.chunks = []
                        it.downloaded_bytes = 0
                        it.supports_range = False
                        self.db.upsert_download(it)
                try:
                    part_path.unlink(missing_ok=True)
                except OSError:
                    pass
                self._run_single_stream_http(
                    download_id, url, extra_headers, part_path, False, pause_ev, cancel_ev, should_stop, host_key=host_key, cookies=cookie_jar, expect_file=expect_file
                )
        else:
            self._run_single_stream_http(
                download_id, url, extra_headers, part_path, supports_range, pause_ev, cancel_ev, should_stop, host_key=host_key, cookies=cookie_jar, expect_file=expect_file
            )

        if cancel_ev.is_set():
            raise _DownloadCancelled()
        if pause_ev.is_set() or self._stop_manager.is_set():
            raise _DownloadPaused()

        with self._lock:
            latest = self._items.get(download_id)
            if latest:
                target_path = Path(latest.save_dir) / latest.filename
        renamed_part = Path(f"{target_path}.aetherpart")
        src_part = renamed_part if renamed_part.exists() else part_path
        src_part.replace(target_path)
        return target_path

    def _apply_http_headers(
        self,
        download_id: str,
        resp: httpx.Response,
        save_dir: Path,
        resuming: bool,
    ) -> None:
        if not (200 <= resp.status_code < 300):
            return
        clen = 0
        content_range = resp.headers.get("content-range") or ""
        if "/" in content_range:
            part = content_range.rsplit("/", 1)[-1].strip()
            if part.isdigit():
                clen = int(part)
        if clen == 0 and resp.status_code != 206 and not content_range:
            raw_len = resp.headers.get("content-length") or ""
            if raw_len.isdigit():
                clen = int(raw_len)
        accept_ranges = (resp.headers.get("accept-ranges") or "").lower()
        supports_range = "bytes" in accept_ranges or bool(content_range)
        cd_name = parse_content_disposition(resp.headers.get("content-disposition"))
        with self._lock:
            item = self._items.get(download_id)
            if not item:
                return
            item.resolved_url = str(resp.url)
            if clen > 0:
                item.total_bytes = clen
            if supports_range:
                item.supports_range = True
            if cd_name and not resuming:
                reserved = self._reserved_filenames(save_dir, download_id)
                unique = _unique_target_path(save_dir, cd_name, reserved=reserved)
                item.filename = unique.name
                self._active_part_paths[download_id] = Path(f"{unique}.aetherpart")
            self.db.upsert_download(item)

    def _effective_chunks_for_item(
        self,
        orig_url: str,
        resolved_url: str,
        host_key: str,
        desired_chunks: int,
        *,
        quality_label: str = "",
        supports_range: bool = False,
    ) -> int:
        if desired_chunks <= 1:
            return 1
        if quality_label == "Debrid Direct":
            return desired_chunks
        low_res = (resolved_url or "").lower()
        if any(hint in low_res for hint in DEBRID_CDN_HINTS):
            return desired_chunks
        if getattr(self.settings, "premium_multi_chunk", False) and supports_range:
            return desired_chunks
        hk = (host_key or "").lower()
        if hk and (hk in SINGLE_CONNECTION_HOSTS or hk in self._single_conn_hosts):
            return 1
        for u in (orig_url, resolved_url):
            dom = (urlparse(u or "").hostname or "").lower()
            if not dom:
                continue
            if dom in self._single_conn_hosts:
                return 1
            if any(h in dom for h in SINGLE_CONNECTION_HOSTS):
                return 1
        return desired_chunks

    def _sleep_interruptible(self, seconds: float, should_stop: Callable[[], bool]) -> None:
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if should_stop():
                return
            time.sleep(0.08)

    def _run_multi_chunk_http(
        self,
        download_id: str,
        url: str,
        extra_headers: dict[str, str],
        part_path: Path,
        total_bytes: int,
        num_chunks: int,
        pause_ev: threading.Event,
        cancel_ev: threading.Event,
        should_stop: Callable[[], bool],
        *,
        host_key: str = "",
        cookies: Any = None,
        expect_file: bool = False,
    ) -> None:
        with self._lock:
            item = self._items[download_id]
            if item.chunks and part_path.exists():
                chunks = [dict(c) for c in item.chunks]
            else:
                chunks = []
                step = total_bytes // num_chunks
                for idx in range(num_chunks):
                    start = idx * step
                    end = (total_bytes - 1) if idx == num_chunks - 1 else (start + step - 1)
                    chunks.append({"id": idx, "start": start, "end": end, "current": start})
                item.chunks = chunks
                self.db.upsert_download(item)

        initial_done = sum(c["current"] - c["start"] for c in chunks)
        part_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(part_path), os.O_CREAT | os.O_RDWR, 0o644)
        try:
            current_size = os.fstat(fd).st_size
            if current_size != total_bytes:
                os.ftruncate(fd, total_bytes)

            chunk_lock = threading.Lock()
            speed_window: list[tuple[float, int]] = []
            last_persist = [time.monotonic()]
            worker_errors: list[Exception] = []
            downshift_ev = threading.Event()
            abort_ev = threading.Event()
            monitor_stop = threading.Event()

            def chunk_stop() -> bool:
                return should_stop() or downshift_ev.is_set() or abort_ev.is_set()

            def download_chunk(chunk_idx: int) -> None:
                c = chunks[chunk_idx]
                end = c["end"]
                attempt = 0
                while True:
                    pos = c["current"]
                    if pos > end or chunk_stop():
                        return
                    headers = self._http_headers(url, extra_headers)
                    headers["Range"] = f"bytes={pos}-{end}"
                    try:
                        with httpx.Client(
                            follow_redirects=True,
                            timeout=httpx.Timeout(30.0, connect=10.0),
                            cookies=cookies,
                        ) as client:
                            with client.stream("GET", url, headers=headers) as resp:
                                if resp.status_code == 509:
                                    hdrs = dict(resp.headers)
                                    wait_s, exact_hdr = parse_retry_after_header(hdrs)
                                    raise _QuotaCooldownError(
                                        wait_s,
                                        host_key or "http",
                                        f"Host quota / rate limit reached (HTTP {resp.status_code})",
                                        exact=exact_hdr,
                                    )
                                if resp.status_code in (503, 429, 403, 502) and num_chunks > 1:
                                    downshift_ev.set()
                                    return
                                if resp.status_code == 200 and pos > 0 and num_chunks > 1:
                                    downshift_ev.set()
                                    return
                                if resp.status_code not in (200, 206):
                                    raise RuntimeError(f"HTTP {resp.status_code} on chunk {chunk_idx}")
                                if expect_file:
                                    ctype = (resp.headers.get("content-type") or "").lower()
                                    cdisp = (resp.headers.get("content-disposition") or "").lower()
                                    if "text/html" in ctype and "attachment" not in cdisp:
                                        raise _HtmlResponseError(
                                            "Host returned a webpage instead of the file (login, quota, or verification gate) — click 'Verify in App' to download."
                                        )
                                skip_bytes = pos if resp.status_code == 200 else 0
                                for data in resp.iter_bytes(chunk_size=65536):
                                    if chunk_stop():
                                        return
                                    if skip_bytes > 0:
                                        if len(data) <= skip_bytes:
                                            skip_bytes -= len(data)
                                            continue
                                        data = data[skip_bytes:]
                                        skip_bytes = 0

                                    remaining = (end - pos) + 1
                                    if len(data) > remaining:
                                        data = data[:remaining]
                                    if not data:
                                        break

                                    self._limiter.consume(len(data), chunk_stop)
                                    if chunk_stop():
                                        return

                                    os.pwrite(fd, data, pos)
                                    pos += len(data)

                                    with chunk_lock:
                                        c["current"] = pos
                                        now = time.monotonic()
                                        speed_window.append((now, len(data)))
                                        cutoff = now - 2.0
                                        while speed_window and speed_window[0][0] < cutoff:
                                            speed_window.pop(0)

                                    if pos > end:
                                        break
                        if pos <= end and not chunk_stop():
                            raise RuntimeError(
                                f"Incomplete chunk {chunk_idx} ({pos - c['start']} / {end - c['start'] + 1} bytes)"
                            )
                        return
                    except (_QuotaCooldownError, _HtmlResponseError):
                        raise
                    except Exception as exc:
                        attempt += 1
                        if chunk_stop() or attempt > MAX_CHUNK_RETRIES:
                            raise exc
                        self._sleep_interruptible(float(attempt), chunk_stop)

            last_recorded = [initial_done]

            def monitor_progress() -> None:
                while not (monitor_stop.is_set() or should_stop() or downshift_ev.is_set()):
                    with chunk_lock:
                        now = time.monotonic()
                        cutoff = now - 2.0
                        while speed_window and speed_window[0][0] < cutoff:
                            speed_window.pop(0)
                        window_bytes = sum(b for _, b in speed_window)
                        bps = window_bytes / 2.0
                        total_done = sum(c["current"] - c["start"] for c in chunks)
                        snapshot_chunks = [dict(c) for c in chunks]
                    if host_key and (total_done - last_recorded[0]) >= 524288:
                        self.quotas.record_transfer(host_key, total_done - last_recorded[0])
                        last_recorded[0] = total_done
                    remaining = max(0, total_bytes - total_done)
                    eta = int(remaining / bps) if bps > 1 else 0
                    with self._lock:
                        it = self._items.get(download_id)
                        if it:
                            it.downloaded_bytes = total_done
                            it.speed_bps = bps
                            it.eta_seconds = eta
                            it.chunks = snapshot_chunks
                            if time.monotonic() - last_persist[0] >= 1.5:
                                last_persist[0] = time.monotonic()
                                self.db.upsert_download(it)
                    self._emit_update()
                    if total_done >= total_bytes:
                        break
                    time.sleep(0.2)

            monitor = threading.Thread(target=monitor_progress, daemon=True)
            monitor.start()

            try:
                with ThreadPoolExecutor(max_workers=len(chunks)) as pool:
                    futures = [pool.submit(download_chunk, i) for i in range(len(chunks))]
                    for f in futures:
                        try:
                            f.result()
                        except Exception as exc:
                            worker_errors.append(exc)
                            abort_ev.set()
            finally:
                monitor_stop.set()
                monitor.join(timeout=1.5)

            if downshift_ev.is_set() and not cancel_ev.is_set() and not pause_ev.is_set():
                with self._lock:
                    if host_key:
                        self._single_conn_hosts.add(host_key.lower())
                    host_dom = (urlparse(url).hostname or "").lower()
                    if host_dom:
                        self._single_conn_hosts.add(host_dom)
                raise _DownshiftToSingleStream()
            final_done = sum(c["current"] - c["start"] for c in chunks)
            if host_key and final_done > last_recorded[0]:
                self.quotas.record_transfer(host_key, final_done - last_recorded[0])
            with self._lock:
                it = self._items.get(download_id)
                if it:
                    it.chunks = [dict(c) for c in chunks]
                    it.downloaded_bytes = final_done
                    self.db.upsert_download(it)

            if worker_errors and not cancel_ev.is_set():
                raise worker_errors[0]
            if not should_stop() and final_done < total_bytes:
                raise RuntimeError(
                    f"Incomplete multi-chunk transfer ({final_done} / {total_bytes} bytes received)"
                )
        finally:
            os.close(fd)

    def _consume_single_stream_chunks(
        self,
        download_id: str,
        chunk_iter: Any,
        part_path: Path,
        append_mode: bool,
        written_start: int,
        expected_total: int,
        should_stop: Callable[[], bool],
        host_key: str,
        quota_buf: list[int],
    ) -> int:
        mode = "ab" if append_mode else "wb"
        written = written_start
        speed_window: list[tuple[float, int]] = []
        last_persist = time.monotonic()
        with open(part_path, mode) as fp:
            for data in chunk_iter:
                if not data:
                    continue
                if should_stop():
                    break
                self._limiter.consume(len(data), should_stop)
                if should_stop():
                    break
                fp.write(data)
                written += len(data)
                if host_key:
                    quota_buf[0] += len(data)
                    if quota_buf[0] >= 524288:
                        self.quotas.record_transfer(host_key, quota_buf[0])
                        quota_buf[0] = 0
                now = time.monotonic()
                speed_window.append((now, len(data)))
                cutoff = now - 2.0
                while speed_window and speed_window[0][0] < cutoff:
                    speed_window.pop(0)
                bps = sum(b for _, b in speed_window) / 2.0
                eta = int((expected_total - written) / bps) if (expected_total > written and bps > 1) else 0
                with self._lock:
                    it = self._items.get(download_id)
                    if it:
                        it.downloaded_bytes = written
                        if expected_total > 0:
                            it.total_bytes = expected_total
                        it.speed_bps = bps
                        it.eta_seconds = eta
                        if now - last_persist >= 1.5:
                            last_persist = now
                            self.db.upsert_download(it)
                self._emit_update()
        return written

    def _try_curl_cffi_stream(
        self,
        download_id: str,
        url: str,
        req_headers: dict[str, str],
        part_path: Path,
        existing: int,
        should_stop: Callable[[], bool],
        host_key: str,
        expect_file: bool,
        quota_buf: list[int],
    ) -> tuple[bool, Path]:
        try:
            from curl_cffi import requests as curl_requests  # type: ignore[import-not-found]
        except Exception:
            return False, part_path
        try:
            with curl_requests.Session(impersonate="chrome") as sess:
                resp = sess.get(url, headers=req_headers, stream=True, timeout=30)
                if resp.status_code >= 400:
                    return False, part_path
                if expect_file:
                    ctype = (resp.headers.get("content-type") or "").lower()
                    cdisp = (resp.headers.get("content-disposition") or "").lower()
                    if "text/html" in ctype and "attachment" not in cdisp:
                        return False, part_path
                append_mode = resp.status_code == 206 and existing > 0
                written = existing if append_mode else 0
                if "bytes" in (resp.headers.get("accept-ranges") or "").lower() or resp.status_code == 206:
                    with self._lock:
                        it = self._items.get(download_id)
                        if it and not it.supports_range:
                            it.supports_range = True
                raw_cd = resp.headers.get("content-disposition") or ""
                if not append_mode and raw_cd:
                    cd_name = parse_content_disposition(raw_cd)
                    if cd_name:
                        with self._lock:
                            it = self._items.get(download_id)
                            if it and it.filename != cd_name:
                                reserved = self._reserved_filenames(part_path.parent, download_id)
                                it.filename = _unique_target_path(part_path.parent, cd_name, reserved=reserved).name
                                part_path = Path(f"{part_path.parent / it.filename}.aetherpart")
                                self._active_part_paths[download_id] = part_path
                                self.db.upsert_download(it)
                clen_raw = resp.headers.get("content-length") or ""
                stream_len = int(clen_raw) if str(clen_raw).isdigit() else 0
                expected_total = (written + stream_len) if (append_mode and stream_len > 0) else stream_len
                final_written = self._consume_single_stream_chunks(
                    download_id,
                    resp.iter_content(chunk_size=65536),
                    part_path,
                    append_mode,
                    written,
                    expected_total,
                    should_stop,
                    host_key,
                    quota_buf,
                )
                if expected_total > 0 and not should_stop() and final_written < expected_total:
                    return False, part_path
                return True, part_path
        except Exception:
            return False, part_path

    def _run_single_stream_http(
        self,
        download_id: str,
        url: str,
        extra_headers: dict[str, str],
        part_path: Path,
        supports_range: bool,
        pause_ev: threading.Event,
        cancel_ev: threading.Event,
        should_stop: Callable[[], bool],
        *,
        host_key: str = "",
        cookies: Any = None,
        expect_file: bool = False,
    ) -> None:
        part_path.parent.mkdir(parents=True, exist_ok=True)
        attempt = 0

        while True:
            with self._lock:
                it_meta = self._items.get(download_id)
                known_total = it_meta.total_bytes if it_meta else 0
                if it_meta and it_meta.supports_range:
                    supports_range = True
            existing = part_path.stat().st_size if (part_path.exists() and supports_range) else 0
            if known_total > 0 and existing == known_total:
                break
            if known_total > 0 and existing > known_total:
                existing = 0

            req_headers = self._http_headers(url, extra_headers)
            if existing > 0:
                req_headers["Range"] = f"bytes={existing}-"

            quota_buf = [0]

            try:
                with httpx.Client(
                    follow_redirects=True,
                    timeout=httpx.Timeout(30.0, connect=10.0),
                    cookies=cookies,
                ) as client:
                    with client.stream("GET", url, headers=req_headers) as resp:
                        if resp.status_code == 416 and existing > 0 and known_total > 0 and existing >= known_total:
                            break
                        if resp.status_code in (429, 509):
                            hdrs = dict(resp.headers)
                            wait_s, exact_hdr = parse_retry_after_header(hdrs)
                            raise _QuotaCooldownError(
                                wait_s,
                                host_key or "http",
                                f"Host quota / rate limit reached (HTTP {resp.status_code})",
                                exact=exact_hdr,
                            )
                        if resp.status_code == 403 and extra_headers.get("Cookie"):
                            cffi_ok, part_path = self._try_curl_cffi_stream(
                                download_id,
                                url,
                                req_headers,
                                part_path,
                                existing,
                                should_stop,
                                host_key,
                                expect_file,
                                quota_buf,
                            )
                            if cffi_ok:
                                break
                        if resp.status_code in (400, 401, 403, 404, 410, 451):
                            raise _PermanentHttpError(f"HTTP {resp.status_code} while downloading")
                        if resp.status_code >= 400:
                            raise RuntimeError(f"HTTP {resp.status_code} while downloading")
                        raw_cdisp = resp.headers.get("content-disposition") or ""
                        if expect_file:
                            ctype = (resp.headers.get("content-type") or "").lower()
                            cdisp_low = raw_cdisp.lower()
                            if "text/html" in ctype and "attachment" not in cdisp_low:
                                raise _HtmlResponseError(
                                    "Host returned a webpage instead of the file (login, quota, or verification gate) — click 'Verify in App' to download."
                                )
                        if "bytes" in (resp.headers.get("accept-ranges") or "").lower() or resp.status_code == 206:
                            supports_range = True
                            with self._lock:
                                it_r = self._items.get(download_id)
                                if it_r and not it_r.supports_range:
                                    it_r.supports_range = True
                        append_mode = resp.status_code == 206 and existing > 0
                        written = existing if append_mode else 0

                        if not append_mode and raw_cdisp:
                            cd_name = parse_content_disposition(raw_cdisp)
                            if cd_name:
                                with self._lock:
                                    it = self._items.get(download_id)
                                    if it and it.filename != cd_name:
                                        reserved = self._reserved_filenames(part_path.parent, download_id)
                                        it.filename = _unique_target_path(part_path.parent, cd_name, reserved=reserved).name
                                        part_path = Path(f"{part_path.parent / it.filename}.aetherpart")
                                        self._active_part_paths[download_id] = part_path
                                        self.db.upsert_download(it)

                        clen_raw = resp.headers.get("content-length") or ""
                        stream_len = int(clen_raw) if clen_raw.isdigit() else 0
                        expected_total = (written + stream_len) if (append_mode and stream_len > 0) else stream_len

                        final_written = self._consume_single_stream_chunks(
                            download_id,
                            resp.iter_bytes(chunk_size=65536),
                            part_path,
                            append_mode,
                            written,
                            expected_total,
                            should_stop,
                            host_key,
                            quota_buf,
                        )
                        if expected_total > 0 and not should_stop() and final_written < expected_total:
                            raise RuntimeError(
                                f"Incomplete HTTP stream ({final_written} / {expected_total} bytes received)"
                            )
                break
            except (_QuotaCooldownError, _PermanentHttpError):
                raise
            except _HtmlResponseError:
                try:
                    if part_path.exists() and part_path.stat().st_size == 0:
                        part_path.unlink(missing_ok=True)
                except OSError:
                    pass
                raise
            except Exception as exc:
                attempt += 1
                if should_stop() or attempt > MAX_CHUNK_RETRIES:
                    raise exc
                self._sleep_interruptible(float(attempt), should_stop)
            finally:
                if host_key and quota_buf[0] > 0:
                    self.quotas.record_transfer(host_key, quota_buf[0])
                    quota_buf[0] = 0

        with self._lock:
            it = self._items.get(download_id)
            if it:
                it.downloaded_bytes = part_path.stat().st_size if part_path.exists() else 0
                self.db.upsert_download(it)

    def _download_ytdlp(
        self,
        download_id: str,
        pause_ev: threading.Event,
        cancel_ev: threading.Event,
    ) -> Path:
        if yt_dlp is None:
            raise RuntimeError("yt-dlp is not installed")

        with self._lock:
            item = self._items[download_id]
            url = item.url
            save_dir = Path(item.save_dir)
            save_dir.mkdir(parents=True, exist_ok=True)
            fmt_choice = item.format_id
            ydl_format_spec = item.ydl_format_spec
            container = item.container
            is_live = item.is_live
            live_from_start = item.live_from_start
            stem = Path(sanitize_filename(item.filename, "media")).stem
            cookies_browser = self.settings.cookies_browser
            cookies_file = self.settings.cookies_file

        format_map = {
            "best": "bestvideo+bestaudio/best",
            "2160p": "bestvideo[height<=2160]+bestaudio/best[height<=2160]/best",
            "1440p": "bestvideo[height<=1440]+bestaudio/best[height<=1440]/best",
            "1080p": "bestvideo[height<=1080]+bestaudio/best[height<=1080]/best",
            "720p": "bestvideo[height<=720]+bestaudio/best[height<=720]/best",
            "480p": "bestvideo[height<=480]+bestaudio/best[height<=480]/best",
            "360p": "bestvideo[height<=360]+bestaudio/best[height<=360]/best",
            "240p": "bestvideo[height<=240]+bestaudio/best[height<=240]/best",
            "144p": "bestvideo[height<=144]+bestaudio/best[height<=144]/best",
            "audio_mp3": "bestaudio/best",
            "audio_flac": "bestaudio/best",
        }
        ffmpeg_ok = has_ffmpeg()
        if not ffmpeg_ok:
            if fmt_choice in ("audio_mp3", "audio_flac"):
                raise RuntimeError("ffmpeg is required for audio conversion. Install ffmpeg and retry.")
            caps = {"2160p": 2160, "1440p": 1440, "1080p": 1080, "720p": 720, "480p": 480, "360p": 360, "240p": 240, "144p": 144}
            cap = caps.get(fmt_choice)
            ydl_format = f"best[height<={cap}]/best" if cap else "best"
        elif ydl_format_spec:
            ydl_format = ydl_format_spec
        else:
            ydl_format = format_map.get(fmt_choice, "bestvideo+bestaudio/best")

        postprocessors: list[dict[str, Any]] = []
        if fmt_choice == "audio_mp3":
            postprocessors.append(
                {
                    "key": "FFmpegExtractAudio",
                    "preferredcodec": "mp3",
                    "preferredquality": "320",
                }
            )
        elif fmt_choice == "audio_flac":
            postprocessors.append(
                {
                    "key": "FFmpegExtractAudio",
                    "preferredcodec": "flac",
                }
            )

        outtmpl = str(save_dir / f"{stem}.%(ext)s")
        final_filepath: list[str] = []
        last_persist = [time.monotonic()]

        def progress_hook(d: dict[str, Any]) -> None:
            if cancel_ev.is_set():
                raise _DownloadCancelled()
            if pause_ev.is_set() or self._stop_manager.is_set():
                raise _DownloadPaused()

            status = d.get("status")
            if status == "downloading":
                downloaded = int(d.get("downloaded_bytes") or 0)
                total = int(d.get("total_bytes") or d.get("total_bytes_estimate") or 0)
                speed = float(d.get("speed") or 0.0)
                eta = int(d.get("eta") or 0)
                with self._lock:
                    it = self._items.get(download_id)
                    if it:
                        it.downloaded_bytes = downloaded
                        if total > 0:
                            it.total_bytes = total
                        it.speed_bps = speed
                        it.eta_seconds = eta
                        now = time.monotonic()
                        if now - last_persist[0] >= 1.5:
                            last_persist[0] = now
                            self.db.upsert_download(it)
                self._emit_update()
            elif status == "finished":
                fn = d.get("filename")
                if fn:
                    final_filepath.append(str(fn))

        def postprocessor_hook(d: dict[str, Any]) -> None:
            info = d.get("info_dict") or {}
            fp = info.get("filepath")
            if fp:
                final_filepath.append(str(fp))

        logger = _SilentYdlLogger()
        ydl_opts: dict[str, Any] = {
            "quiet": True,
            "no_warnings": True,
            "noprogress": True,
            "logger": logger,
            "format": ydl_format,
            "outtmpl": outtmpl,
            "postprocessors": postprocessors,
            "progress_hooks": [progress_hook],
            "postprocessor_hooks": [postprocessor_hook],
            "retries": 5,
            "fragment_retries": 5,
            "continuedl": True,
            "socket_timeout": 30,
            "js_runtimes": detect_js_runtimes(),
            "remote_components": ["ejs:github"],
        }
        if not fmt_choice.startswith("audio_") and not is_live and ffmpeg_ok:
            ydl_opts["merge_output_format"] = (
                container if container in ("mp4", "webm", "mkv") else "mp4"
            )
        if is_live:
            ydl_opts["hls_use_mpegts"] = True
            ydl_opts["hls_prefer_native"] = True
            if live_from_start:
                ydl_opts["live_from_start"] = True

        cookie_opts = ydl_cookie_opts(cookies_browser, cookies_file)
        if cookie_opts:
            ydl_opts.update(cookie_opts)
        if self.settings.speed_limit_kbps > 0:
            ydl_opts["ratelimit"] = self.settings.speed_limit_kbps * 1024

        def run_ydl(opts: dict[str, Any]) -> None:
            with yt_dlp.YoutubeDL(opts) as ydl:
                info = ydl.extract_info(url, download=True)
                if info and not final_filepath:
                    prepared = ydl.prepare_filename(info)
                    final_filepath.append(prepared)

        try:
            run_ydl(ydl_opts)
        except (_DownloadCancelled, _DownloadPaused):
            raise
        except Exception as first_exc:
            # If live_from_start was unsupported by the broadcast, retry from current live edge
            if is_live and ydl_opts.get("live_from_start") and not cancel_ev.is_set() and not pause_ev.is_set():
                retry_live = {k: v for k, v in ydl_opts.items() if k != "live_from_start"}
                try:
                    run_ydl(retry_live)
                    first_exc = None  # type: ignore[assignment]
                except (_DownloadCancelled, _DownloadPaused):
                    raise
                except Exception as exc2:
                    first_exc = exc2
            if first_exc is not None:
                # If cookies triggered a session/challenge failure on a public stream, retry once without cookies
                if cookie_opts and not cancel_ev.is_set() and not pause_ev.is_set():
                    no_ck_opts = {k: v for k, v in ydl_opts.items() if k != "cookiefile"}
                    no_ck_opts.pop("live_from_start", None)
                    try:
                        run_ydl(no_ck_opts)
                        first_exc = None  # type: ignore[assignment]
                    except (_DownloadCancelled, _DownloadPaused):
                        raise
                    except Exception:
                        pass
            if first_exc is not None:
                raise RuntimeError(logger.last_error or str(first_exc)) from first_exc

        if final_filepath:
            candidate = Path(final_filepath[-1])
            if fmt_choice == "audio_mp3":
                mp3_cand = candidate.with_suffix(".mp3")
                if mp3_cand.exists():
                    return mp3_cand
            elif fmt_choice == "audio_flac":
                flac_cand = candidate.with_suffix(".flac")
                if flac_cand.exists():
                    return flac_cand
            if candidate.exists():
                return candidate
            for alt_ext in (".ts", ".mp4", ".webm", ".mkv"):
                alt = candidate.with_suffix(alt_ext)
                if alt.exists():
                    return alt
        return save_dir / item.filename
