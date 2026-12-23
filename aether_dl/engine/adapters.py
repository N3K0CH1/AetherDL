# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Protocol download adapters (MEGA AES-CTR, BitTorrent P2P, FTP/FTPS, Data-URI, and yt-dlp) mixin."""

from __future__ import annotations

import base64
import ftplib
import ntpath
import os
from pathlib import Path
import re
import socket
import sys
import threading
import time
from typing import Any
from urllib.parse import unquote, unquote_to_bytes, urlparse

from ..fs_io import (
    _DownloadCancelled,
    _DownloadPaused,
    _InsufficientDiskSpaceError,
    _allocated_disk_bytes,
    _fs_exists,
    _fs_is_dir,
    _fs_is_file,
    _fs_mkdir,
    _fs_stat,
    _is_disk_full_error,
    _norm_cli_path,
    _safe_host_path,
    _safe_replace,
    _safe_unlink,
    _unique_target_path,
    _win_long_fs_path,
)
from ..link_analyzer import _SilentYdlLogger
from ..mega_engine import MegaQuotaExceeded, parse_mega_url
from ..net_utils import filter_supported_kwargs, infer_category, is_loopback_url, normalize_proxy_url, sanitize_filename
from ..torrent_engine import load_torrent_b64_from_resolved
from .constants import (
    QUOTA_FLUSH_BYTES,
    _KNOWN_MEDIA_EXTS,
    _QuotaCooldownError,
    _sanitize_torrent_root_name,
)
from .hooks import (
    _ensure_disk_space,
    _fast_preallocate,
    _get_yt_dlp,
    detect_js_runtimes,
    find_binary,
    has_ffmpeg,
    has_torrent_engine,
    resolve_mega_url,
    stream_mega_file,
    ydl_cookie_opts,
)
from . import hooks as _engine_hooks
from .limiter import SpeedMeter


def _mega_hook_target(name: str) -> Any:
    """Return the effective (possibly test-patched) MEGA callable behind a `hooks` facade wrapper for signature checks."""
    orig = getattr(_engine_hooks, f"_orig_{name}", None)
    if orig is None:
        return getattr(_engine_hooks, name)
    return _engine_hooks._dl_hook(name, orig, "aether_dl.mega_engine")


if hasattr(ftplib, "FTP_TLS"):

    class _ResumingFTP_TLS(ftplib.FTP_TLS):
        """Verified FTP_TLS subclass resuming the control channel's TLS session on data sockets (explicit & implicit 990)."""

        def __init__(self, *args: Any, implicit: bool = False, **kwargs: Any) -> None:
            if "context" not in kwargs or kwargs["context"] is None:
                from ..net_utils import _default_ssl_context
                kwargs["context"] = _default_ssl_context(http2=False)
            self._implicit_tls = bool(implicit)
            super().__init__(*args, **kwargs)

        def connect(self, host: str = "", port: int = 0, timeout: Any = -999, source_address: Any = None) -> str:
            if not self._implicit_tls:
                return super().connect(host, port, timeout, source_address)
            if host:
                self.host = host
            if port > 0:
                self.port = port
            if timeout != -999:
                self.timeout = timeout
            if source_address is not None:
                self.source_address = source_address
            raw_sock = socket.create_connection((self.host, self.port), self.timeout, source_address=self.source_address)
            try:
                self.sock = self.context.wrap_socket(raw_sock, server_hostname=self.host)
            except Exception:
                raw_sock.close()
                raise
            self.af = self.sock.family
            try:
                self.file = self.sock.makefile("r", encoding=self.encoding)
                self.welcome = self.getresp()
            except Exception:
                try:
                    if getattr(self, "file", None) is not None:
                        self.file.close()
                except Exception:
                    pass
                try:
                    self.sock.close()
                except Exception:
                    pass
                raise
            return self.welcome

        def ntransfercmd(self, cmd: str, rest: Any = None) -> tuple[Any, Any]:
            conn, size = ftplib.FTP.ntransfercmd(self, cmd, rest)
            if self._prot_p:
                try:
                    ctl_sess = getattr(self.sock, "session", None)
                    if ctl_sess is not None:
                        conn = self.context.wrap_socket(conn, server_hostname=self.host, session=ctl_sess)
                    else:
                        conn = self.context.wrap_socket(conn, server_hostname=self.host)
                except Exception:
                    conn.close()
                    raise
            return conn, size
else:
    _ResumingFTP_TLS = ftplib.FTP  # type: ignore[assignment,misc]


class _ProtocolAdaptersMixin:
    """Executes non-HTTP protocol downloads (`data`, `mega`, `torrent`, `ftp`, `ytdlp`)."""

    def _download_data_uri(
        self,
        download_id: str,
        pause_ev: threading.Event,
        cancel_ev: threading.Event,
    ) -> Path:
        with self._lock:
            item = self._items.get(download_id)
            if item is None or cancel_ev.is_set():
                raise _DownloadCancelled()
            url = item.url
            save_dir = Path(item.save_dir)
            reserved = self._reserved_filenames(save_dir, download_id)
            target_path = _unique_target_path(save_dir, item.filename, reserved=reserved)
            item.filename = target_path.name

        if cancel_ev.is_set():
            raise _DownloadCancelled()
        if pause_ev.is_set():
            raise _DownloadPaused()

        header, _, payload = url.partition(",")
        is_b64 = ";base64" in header.lower()
        raw = base64.b64decode(unquote(payload)) if is_b64 else unquote_to_bytes(payload)
        _ensure_disk_space(save_dir, len(raw))
        if cancel_ev.is_set():
            raise _DownloadCancelled()
        _fs_mkdir(save_dir, parents=True, exist_ok=True)
        with open(_win_long_fs_path(target_path), "wb") as dfp:
            dfp.write(raw)
        with self._lock:
            it = self._items.get(download_id)
            if it is None or cancel_ev.is_set():
                try:
                    _safe_unlink(target_path)
                except OSError:
                    pass
                raise _DownloadCancelled()
            it.total_bytes = len(raw)
            it.downloaded_bytes = len(raw)
            self.db.upsert_download(it)
        return target_path

    def _download_mega(
        self,
        download_id: str,
        pause_ev: threading.Event,
        cancel_ev: threading.Event,
        *,
        proxy_url: str | None = None,
        local_address: str | None = None,
    ) -> Path:
        with self._lock:
            item = self._items.get(download_id)
            if item is None or cancel_ev.is_set():
                raise _DownloadCancelled()
            orig_url = item.url
            orig_filename = item.filename
            resolved_url = (item.resolved_url or "").strip()
            save_dir = Path(item.save_dir)
            _fs_mkdir(save_dir, parents=True, exist_ok=True)
            part_candidate = save_dir / f"{item.filename}.aetherpart"
            reserved = self._reserved_filenames(save_dir, download_id)
            can_resume = _fs_exists(part_candidate) and (bool(item.chunks) or item.downloaded_bytes > 0) and (
                item.filename.lower() not in reserved
            )
            if can_resume:
                target_path = save_dir / item.filename
                part_path = Path(f"{target_path}.aetherpart")
                if item.chunks:
                    # Crash/SIGKILL recovery of a preallocated parallel MEGA .aetherpart:
                    # truncate to contiguous completed prefix so resume never mistakes zero-filled extents for 100%!
                    keep_prefix = 0
                    for ch in sorted(item.chunks, key=lambda c: c.get("start", 0)):
                        if ch.get("start", 0) != keep_prefix:
                            break
                        cur = max(ch.get("start", 0), int(ch.get("current", 0)))
                        keep_prefix = cur
                        if cur <= int(ch.get("end", -1)):
                            break
                    # A failed truncate AND unlink must propagate (chunks stay persisted) rather than clearing
                    # chunks over a still-preallocated zero-filled part that would later look 100% complete.
                    if _fs_exists(part_path):
                        keep_prefix = min(keep_prefix, _fs_stat(part_path).st_size)
                        if keep_prefix > 0:
                            try:
                                os.truncate(_win_long_fs_path(part_path), keep_prefix)
                            except OSError:
                                keep_prefix = 0
                                _safe_unlink(part_path)
                        else:
                            _safe_unlink(part_path)
                    else:
                        keep_prefix = 0
                    item.chunks = []
                    item.downloaded_bytes = keep_prefix
                    self.db.upsert_download(item)
            else:
                if item.filename.lower() not in reserved and _fs_exists(part_candidate):
                    try:
                        if _fs_stat(part_candidate).st_size == 0:
                            _safe_unlink(part_candidate)
                    except OSError:
                        pass
                target_path = _unique_target_path(save_dir, item.filename, reserved=reserved)
                item.filename = target_path.name
                item.chunks = []
                item.downloaded_bytes = 0
                self.db.upsert_download(item)
                part_path = Path(f"{target_path}.aetherpart")
            self._active_part_paths[download_id] = part_path
            if not item.host_key:
                item.host_key = "mega"
            desired_chunks = self.settings.chunks_per_download
            known_total = item.total_bytes

        def should_stop() -> bool:
            return pause_ev.is_set() or cancel_ev.is_set() or self._stop_manager.is_set()

        # Resolve initial node metadata if resolved_url is empty or still points to a mega.nz share webpage
        if not resolved_url or resolved_url == orig_url or parse_mega_url(resolved_url) is not None:
            try:
                rm_kw: dict[str, Any] = {"proxy_url": proxy_url, "raise_on_cooldown": True}
                if local_address:
                    rm_kw["local_address"] = local_address
                # Supported kwargs resolved upfront: never retry unproxied on an internal TypeError
                resolved_items = resolve_mega_url(
                    orig_url, **filter_supported_kwargs(_mega_hook_target("resolve_mega_url"), rm_kw)
                )
            except MegaQuotaExceeded as exc:
                raise _QuotaCooldownError(exc.wait_seconds, "mega", str(exc), exact=True) from exc
            if not resolved_items:
                raise RuntimeError("Could not resolve MEGA download link")
            chosen = next((x for x in resolved_items if x.filename == target_path.name), resolved_items[0])
            if chosen.status == "error":
                raise RuntimeError(chosen.error or "MEGA link error")
            resolved_url = chosen.resolved_url
            if chosen.url:
                orig_url = chosen.url
            if chosen.size_bytes > 0 and known_total == 0:
                known_total = chosen.size_bytes
            with self._lock:
                it = self._items.get(download_id)
                if it:
                    if chosen.url:
                        it.url = chosen.url
                    it.resolved_url = resolved_url
                    if chosen.size_bytes > 0 and it.total_bytes == 0:
                        it.total_bytes = chosen.size_bytes
                    if (
                        not can_resume
                        and chosen.filename
                        and (
                            orig_filename == "MEGA File"
                            or "." not in orig_filename
                            or orig_filename.lower() in ("mega.nz", "mega.co.nz")
                        )
                    ):
                        res_now = self._reserved_filenames(save_dir, download_id)
                        new_tp = _unique_target_path(save_dir, chosen.filename, reserved=res_now)
                        target_path = new_tp
                        part_path = Path(f"{target_path}.aetherpart")
                        it.filename = target_path.name
                        it.category = infer_category(it.filename)
                        self._active_part_paths[download_id] = part_path
                    it.supports_range = True
                    self.db.upsert_download(it)

        meter = SpeedMeter()
        mega_cb_lock = threading.Lock()
        last_persist = [time.monotonic()]
        last_ui_tick = [0.0]
        last_quota_flush = [time.monotonic()]
        quota_buf = [0]
        last_written = [_fs_stat(part_path).st_size if _fs_exists(part_path) else 0]
        disk_checked = [False]
        enc_checked = [False]
        head_checked_in_mem = [False]

        def on_head_bytes(head: bytes, total_bytes: int) -> None:
            with mega_cb_lock:
                head_checked_in_mem[0] = True
                if not enc_checked[0] and len(head) >= 64:
                    res_enc = self._check_incoming_archive_bytes(download_id, head, total_bytes=total_bytes)
                    if res_enc is not None or len(head) >= 8192:
                        enc_checked[0] = True

        def _update_mega_progress(written: int, total_bytes: int, snap_chunks: list[dict[str, int]] | None = None) -> None:
            persist_snap: tuple[int, int, float, int, list[dict[str, int]] | None] | None = None
            should_emit = False
            quota_to_record = 0
            with mega_cb_lock:
                if not disk_checked[0] and total_bytes > 0:
                    disk_checked[0] = True
                    _ensure_disk_space(part_path.parent, total_bytes, already_allocated=_allocated_disk_bytes(part_path))
                # Parallel mode delivers real chunk-0 bytes via on_head_bytes; never read zero-filled prealloc offset 0!
                if snap_chunks is None and not head_checked_in_mem[0] and not enc_checked[0] and written >= 64 and _fs_exists(part_path):
                    try:
                        with open(_win_long_fs_path(part_path), "rb") as _hfp:
                            _head = _hfp.read(8192)
                        res_enc = self._check_incoming_archive_bytes(download_id, _head, total_bytes=total_bytes)
                        if res_enc is not None or len(_head) >= 8192:
                            enc_checked[0] = True
                    except OSError:
                        pass
                # When truncating to contiguous prefix on pause/downshift/509, snap_chunks is [] (explicit reset)
                is_prefix_reset = snap_chunks is not None and len(snap_chunks) == 0
                if not is_prefix_reset and written < last_written[0]:
                    written = last_written[0]
                delta = max(0, written - last_written[0])
                last_written[0] = written
                now = time.monotonic()
                if delta > 0:
                    quota_buf[0] += delta
                    meter.record(delta, now)
                    if quota_buf[0] >= QUOTA_FLUSH_BYTES or (now - last_quota_flush[0]) >= 5.0:
                        quota_to_record = quota_buf[0]
                        quota_buf[0] = 0
                        last_quota_flush[0] = now
                force_tick = (total_bytes > 0 and written >= total_bytes) or snap_chunks is not None
                if force_tick or (now - last_ui_tick[0]) >= 0.1:
                    last_ui_tick[0] = now
                    bps = meter.sample(now)
                    eta = int((total_bytes - written) / bps) if (total_bytes > written and bps > 1) else 0
                    with self._lock:
                        self._last_progress_ts[download_id] = now
                        it = self._items.get(download_id)
                        if it and is_prefix_reset:
                            if it.status in ("downloading", "paused", "queued"):
                                it.downloaded_bytes = written
                                if total_bytes > 0:
                                    it.total_bytes = total_bytes
                                it.chunks = []
                                if it.status == "downloading":
                                    it.speed_bps = bps
                                    it.eta_seconds = eta
                                last_persist[0] = now
                                self.db.upsert_download(it)
                        elif it and it.status == "downloading":
                            chunks_became_active = bool(snap_chunks) and not it.chunks
                            it.downloaded_bytes = written
                            if total_bytes > 0:
                                it.total_bytes = total_bytes
                            it.speed_bps = bps
                            it.eta_seconds = eta
                            if snap_chunks is not None:
                                it.chunks = snap_chunks
                            if chunks_became_active or now - last_persist[0] >= 1.5:
                                last_persist[0] = now
                                persist_snap = (
                                    it.total_bytes,
                                    it.downloaded_bytes,
                                    it.speed_bps,
                                    it.eta_seconds,
                                    list(it.chunks) if it.chunks else [],
                                )
                    should_emit = True
            if quota_to_record > 0:
                self.quotas.record_transfer("mega", quota_to_record)
            if persist_snap is not None:
                self.db.update_download_progress(
                    download_id,
                    total_bytes=persist_snap[0],
                    downloaded_bytes=persist_snap[1],
                    speed_bps=persist_snap[2],
                    eta_seconds=persist_snap[3],
                    chunks=persist_snap[4],
                )
            if should_emit:
                self._emit_update()

        def on_chunk(written: int, total_bytes: int) -> None:
            _update_mega_progress(written, total_bytes, snap_chunks=None)

        def on_chunks_update(chunks_snap: list[dict[str, int]], written: int, total_bytes: int) -> None:
            _update_mega_progress(written, total_bytes, snap_chunks=chunks_snap)

        mega_ok = False
        try:
            mega_kwargs: dict[str, Any] = {
                "consume_rate": self._limiter.consume,
                "should_stop": should_stop,
                "on_chunk": on_chunk,
                "max_chunks": desired_chunks,
                "expected_size": known_total,
                "expected_filename": target_path.name,
                "on_head_bytes": on_head_bytes,
                "preallocate_fn": _fast_preallocate,
                "on_chunks_update": on_chunks_update,
            }
            sm_kw: dict[str, Any] = {"proxy_url": proxy_url, "throttle": self._limiter}
            if local_address:
                sm_kw["local_address"] = local_address
            # Supported kwargs resolved upfront: never retry unproxied on an internal TypeError
            stream_mega_file(
                orig_url,
                resolved_url,
                part_path,
                **filter_supported_kwargs(_mega_hook_target("stream_mega_file"), sm_kw),
                **mega_kwargs,
            )
            mega_ok = True
        except MegaQuotaExceeded as exc:
            raise _QuotaCooldownError(exc.wait_seconds, "mega", str(exc), exact=True) from exc
        finally:
            if quota_buf[0] > 0:
                self.quotas.record_transfer("mega", quota_buf[0])
                quota_buf[0] = 0
            if not mega_ok or should_stop():
                with self._lock:
                    it_chk = self._items.get(download_id)
                    has_mc = bool(it_chk and it_chk.chunks)
                if not has_mc and _fs_exists(part_path):
                    try:
                        if _fs_stat(part_path).st_size == 0:
                            _safe_unlink(part_path)
                    except OSError:
                        pass

        if cancel_ev.is_set():
            raise _DownloadCancelled()
        if pause_ev.is_set() or self._stop_manager.is_set():
            raise _DownloadPaused()
        if _fs_exists(part_path):
            with self._lock:
                if cancel_ev.is_set() or download_id not in self._items:
                    raise _DownloadCancelled()
                if _fs_exists(target_path) and part_path.resolve() != target_path.resolve():
                    reserved = self._reserved_filenames(target_path.parent, download_id)
                    target_path = _unique_target_path(target_path.parent, target_path.name, reserved=reserved)
                    it_ren = self._items.get(download_id)
                    if it_ren:
                        it_ren.filename = target_path.name
            _safe_replace(part_path, target_path)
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
        with self._backend_lock:
            rpc = self.torrent_rpc

        with self._lock:
            item = self._items.get(download_id)
            if item is None or cancel_ev.is_set():
                raise _DownloadCancelled()
            orig_url = item.url
            resolved_url = item.resolved_url or item.url
            save_dir = Path(item.save_dir)
            _fs_mkdir(save_dir, parents=True, exist_ok=True)
            gid = item.torrent_gid
            known_total = item.total_bytes
            known_done = item.downloaded_bytes
            prior_ul_bytes = max(0, int(item.uploaded_bytes or 0))
            prior_seed_secs = max(0.0, float(item.seeding_elapsed_secs or 0.0))
            stop_seed_ev = self._stop_seed_flags.setdefault(download_id, threading.Event())

        checked_disk_total = 0
        if known_total > 0:
            _ensure_disk_space(save_dir, known_total, already_allocated=known_done)
            checked_disk_total = known_total

        if cancel_ev.is_set():
            raise _DownloadCancelled()
        if pause_ev.is_set() or self._stop_manager.is_set():
            raise _DownloadPaused()

        rpc.ensure_running(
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

        if cancel_ev.is_set():
            raise _DownloadCancelled()
        if pause_ev.is_set() or self._stop_manager.is_set():
            raise _DownloadPaused()

        # Resume existing gid or enqueue magnet / torrent file/base64 into the active BitTorrent backend
        complete_resume_grace = 0
        resumed_existing_gid = False
        if gid:
            try:
                st = rpc.tell_status(gid)
                st_state = st.get("status")
                if st_state == "error":
                    try:
                        rpc.remove(gid)
                    except Exception:
                        pass
                    gid = ""
                elif st_state == "removed":
                    gid = ""
                elif st_state == "complete" and st.get("followedBy"):
                    gid = str(st["followedBy"][0])
                    with self._lock:
                        it = self._items.get(download_id)
                        if it:
                            it.torrent_gid = gid
                            self.db.upsert_download(it)
                    st = rpc.tell_status(gid)
                    st_state = st.get("status")
                if gid:
                    resumed_existing_gid = True
                if gid and st_state == "paused":
                    rpc.unpause(gid)
                elif gid and st_state == "complete":
                    # Paused seeding torrents may report 'complete' until unpaused if seed targets remain
                    target_ratio = float(self.settings.torrent_seed_ratio or 0.0)
                    target_mins = int(self.settings.torrent_seed_time_mins or 0)
                    ul_b = max(prior_ul_bytes, int(st.get("uploadLength") or 0))
                    tot_b = int(st.get("totalLength") or 0)
                    cur_ratio = (ul_b / tot_b) if tot_b > 0 else 0.0
                    if (target_ratio > 0.0 and cur_ratio < target_ratio) or (target_mins > 0 and prior_seed_secs < target_mins * 60.0):
                        rpc.unpause(gid)
                        complete_resume_grace = 3
            except Exception:
                gid = ""
                resumed_existing_gid = False

        if not gid:
            b64_data = load_torrent_b64_from_resolved(resolved_url)
            if b64_data:
                gid = rpc.add_torrent_b64(
                    b64_data,
                    str(save_dir),
                    sequential=self.settings.torrent_sequential,
                )
            elif (resolved_url or "").startswith("torrent-file://"):
                raise RuntimeError(
                    "Cached .torrent metadata file is missing from disk — please re-add the .torrent file."
                )
            else:
                magnet = orig_url if orig_url.lower().startswith("magnet:") else resolved_url
                gid = rpc.add_magnet(
                    magnet,
                    str(save_dir),
                    sequential=self.settings.torrent_sequential,
                )
            with self._lock:
                it = self._items.get(download_id)
                if it:
                    it.torrent_gid = gid
                    self.db.upsert_download(it)

        def torrent_stop() -> bool:
            return cancel_ev.is_set() or pause_ev.is_set() or stop_seed_ev.is_set() or self._stop_manager.is_set()

        def _rpc_remove_with_cancel_flag() -> None:
            with self._lock:
                del_f = download_id in self._delete_on_cancel
            try:
                rpc.remove(gid, delete_files=del_f)
            except TypeError:
                rpc.remove(gid)
            except Exception:
                pass

        last_persist = time.monotonic()
        seeding_started_at: float | None = None
        meta_started_at = time.monotonic()
        final_name = ""
        completed_cleanly = False
        removed_polls = 0
        unpause_attempts = 0
        rpc_err_streak = 0
        session_ul_baseline: int | None = None if resumed_existing_gid else 0

        while not self._stop_manager.is_set():
            if cancel_ev.is_set():
                _rpc_remove_with_cancel_flag()
                raise _DownloadCancelled()
            if stop_seed_ev.is_set():
                try:
                    rpc.remove(gid)
                except Exception:
                    pass
                with self._lock:
                    it = self._items.get(download_id)
                    if it:
                        it.torrent_gid = ""
                        self.db.upsert_download(it)
                completed_cleanly = True
                break
            if pause_ev.is_set():
                rpc.pause(gid)
                raise _DownloadPaused()

            try:
                st = rpc.tell_status(gid)
                rpc_err_streak = 0
            except Exception as exc:
                rpc_err_streak += 1
                if rpc_err_streak < 3 and not torrent_stop():
                    self._sleep_interruptible(1.0, torrent_stop)
                    continue
                try:
                    rpc.pause(gid)
                except Exception:
                    pass
                eng_name = getattr(rpc, "engine_id", "torrent") or "torrent"
                raise RuntimeError(f"{eng_name} RPC error: {exc}") from exc

            a_status = str(st.get("status") or "")
            # Once metadata arrives for a magnet link, aria2c may follow with a real content GID
            followed_by = st.get("followedBy") or []
            if a_status in ("complete", "removed") and followed_by:
                gid = str(followed_by[0])
                removed_polls = 0
                with self._lock:
                    it = self._items.get(download_id)
                    if it:
                        it.torrent_gid = gid
                        self.db.upsert_download(it)
                self._sleep_interruptible(0.25, torrent_stop)
                continue

            if a_status == "error":
                try:
                    rpc.pause(gid)
                except Exception:
                    pass
                raise RuntimeError(str(st.get("errorMessage") or "BitTorrent download error"))
            if a_status == "removed":
                if cancel_ev.is_set():
                    raise _DownloadCancelled()
                removed_polls += 1
                if removed_polls >= 3:
                    raise RuntimeError("Torrent was removed unexpectedly by the BitTorrent backend")
                self._sleep_interruptible(0.5, torrent_stop)
                continue
            removed_polls = 0

            if a_status == "paused":
                if pause_ev.is_set() or self._stop_manager.is_set():
                    raise _DownloadPaused()
                unpause_attempts += 1
                if unpause_attempts <= 3:
                    try:
                        rpc.unpause(gid)
                    except Exception:
                        pass
                    self._sleep_interruptible(0.5, torrent_stop)
                    continue
                err_hint = str(st.get("errorMessage") or "").strip()
                raise RuntimeError(err_hint or "Torrent stayed paused unexpectedly in the BitTorrent backend")
            unpause_attempts = 0

            done = int(st.get("completedLength") or 0)
            total = int(st.get("totalLength") or 0)
            dl_bps = float(st.get("downloadSpeed") or 0)
            ul_bps = float(st.get("uploadSpeed") or 0)
            session_ul_bytes = int(st.get("uploadLength") or 0)
            if session_ul_baseline is None:
                session_ul_baseline = session_ul_bytes
            elif session_ul_bytes < session_ul_baseline:
                session_ul_baseline = 0
            cum_ul_bytes = prior_ul_bytes + max(0, session_ul_bytes - session_ul_baseline)
            seeders = int(st.get("numSeeders") or 0)
            peers = int(st.get("connections") or 0)
            raw_ratio = (cum_ul_bytes / total) if total > 0 else 0.0
            ratio = round(raw_ratio, 2)
            eta = int((total - done) / dl_bps) if (total > done and dl_bps > 1) else 0

            if total > checked_disk_total:
                try:
                    # Account for disk blocks already preallocated by the torrent daemon (resolving relative paths & dirs)
                    alloc_on_disk = 0
                    seen_tf_paths: set[str] = set()
                    for tf in st.get("files") or []:
                        tf_path = str((tf or {}).get("path") or "").strip()
                        if not tf_path:
                            continue
                        p_tf = Path(tf_path)
                        if not p_tf.is_absolute():
                            p_tf = save_dir / p_tf
                        if _fs_is_dir(p_tf):
                            try:
                                for sub_f in p_tf.rglob("*"):
                                    if _fs_is_file(sub_f):
                                        try:
                                            sub_key = str(sub_f.resolve())
                                        except OSError:
                                            sub_key = str(sub_f)
                                        if sub_key not in seen_tf_paths:
                                            seen_tf_paths.add(sub_key)
                                            alloc_on_disk += _allocated_disk_bytes(sub_f)
                            except OSError:
                                pass
                        else:
                            try:
                                tf_key = str(p_tf.resolve())
                            except OSError:
                                tf_key = str(p_tf)
                            if tf_key not in seen_tf_paths:
                                seen_tf_paths.add(tf_key)
                                alloc_on_disk += _allocated_disk_bytes(p_tf)
                    _ensure_disk_space(save_dir, total, already_allocated=max(done, alloc_on_disk))
                    checked_disk_total = total
                except Exception:
                    try:
                        rpc.pause(gid)
                    except Exception:
                        pass
                    raise

            bt_info = (st.get("bittorrent") or {}).get("info") or {}
            bt_name = str(bt_info.get("name") or "")
            if bt_name:
                clean_bt = _sanitize_torrent_root_name(bt_name)
                if clean_bt:
                    final_name = clean_bt
            elif not final_name:
                files = st.get("files") or []
                if files and files[0].get("path"):
                    cand = Path(str(files[0]["path"])).name
                    if cand and not cand.startswith("[METADATA]"):
                        clean_cand = _sanitize_torrent_root_name(cand)
                        if clean_cand:
                            final_name = clean_cand

            now = time.monotonic()
            # Guard against dead magnets holding a download slot indefinitely
            if total == 0 and peers == 0 and seeders == 0 and (now - meta_started_at) >= 300.0:
                try:
                    rpc.remove(gid)
                except Exception:
                    pass
                with self._lock:
                    it = self._items.get(download_id)
                    if it:
                        it.torrent_gid = ""
                        self.db.upsert_download(it)
                raise RuntimeError("Magnet metadata timed out after 5 minutes with 0 peers — retry when peers are online")
            if total > 0 or peers > 0 or seeders > 0:
                meta_started_at = now

            seeding_now = total > 0 and done >= total and a_status == "active"
            if seeding_now and seeding_started_at is None:
                seeding_started_at = now
            elif not seeding_now:
                if seeding_started_at is not None:
                    prior_seed_secs += max(0.0, now - seeding_started_at)
                seeding_started_at = None
            cum_seed_secs = prior_seed_secs + (max(0.0, now - seeding_started_at) if seeding_started_at is not None else 0.0)
            persist_bt: dict[str, Any] | None = None
            with self._lock:
                it = self._items.get(download_id)
                cur_pf = self._pause_flags.get(download_id)
                if (
                    it is None
                    or cancel_ev.is_set()
                    or pause_ev.is_set()
                    or self._stop_manager.is_set()
                    or (cur_pf is not None and cur_pf is not pause_ev)
                    or it.status in ("completed", "paused")
                ):
                    break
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
                it.uploaded_bytes = cum_ul_bytes
                it.seeding_elapsed_secs = cum_seed_secs
                it.eta_seconds = 0 if seeding_now else eta
                it.status = "seeding" if seeding_now else "downloading"
                if now - last_persist >= 1.5:
                    last_persist = now
                    persist_bt = {
                        "total_bytes": it.total_bytes,
                        "downloaded_bytes": it.downloaded_bytes,
                        "speed_bps": it.speed_bps,
                        "eta_seconds": it.eta_seconds,
                        "seeders": it.seeders,
                        "peers": it.peers,
                        "upload_bps": it.upload_bps,
                        "share_ratio": it.share_ratio,
                        "uploaded_bytes": it.uploaded_bytes,
                        "seeding_elapsed_secs": it.seeding_elapsed_secs,
                        "status": it.status,
                        "filename": it.filename,
                    }
            if persist_bt is not None:
                self.db.update_download_progress(download_id, **persist_bt)
            self._emit_update()

            if seeding_now:
                complete_resume_grace = 0
                target_ratio = float(self.settings.torrent_seed_ratio or 0.0)
                target_mins = int(self.settings.torrent_seed_time_mins or 0)
                seed_done = (
                    stop_seed_ev.is_set()
                    or (target_ratio <= 0.0 and target_mins <= 0)
                    or (target_ratio > 0.0 and raw_ratio >= target_ratio)
                    or (target_mins > 0 and cum_seed_secs >= target_mins * 60.0)
                )
                if seed_done:
                    rpc.remove(gid)
                    with self._lock:
                        it = self._items.get(download_id)
                        if it:
                            it.torrent_gid = ""
                            it.uploaded_bytes = cum_ul_bytes
                            it.seeding_elapsed_secs = cum_seed_secs
                            self.db.upsert_download(it)
                    completed_cleanly = True
                    break

            if a_status == "complete":
                if complete_resume_grace > 0:
                    complete_resume_grace -= 1
                    self._sleep_interruptible(0.5, torrent_stop)
                    continue
                rpc.remove(gid)
                with self._lock:
                    it = self._items.get(download_id)
                    if it:
                        it.torrent_gid = ""
                        self.db.upsert_download(it)
                completed_cleanly = True
                break

            self._sleep_interruptible(0.5, torrent_stop)

        if not completed_cleanly:
            if cancel_ev.is_set():
                _rpc_remove_with_cancel_flag()
                raise _DownloadCancelled()
            if stop_seed_ev.is_set():
                try:
                    rpc.remove(gid)
                except Exception:
                    pass
                with self._lock:
                    it = self._items.get(download_id)
                    if it:
                        it.torrent_gid = ""
                        self.db.upsert_download(it)
            else:
                try:
                    rpc.pause(gid)
                except Exception:
                    pass
                raise _DownloadPaused()

        with self._lock:
            it = self._items.get(download_id)
            if it is None:
                raise _DownloadCancelled()
            return Path(it.save_dir) / (final_name or it.filename)

    def _download_ftp(
        self,
        download_id: str,
        pause_ev: threading.Event,
        cancel_ev: threading.Event,
    ) -> Path:
        with self._lock:
            item = self._items.get(download_id)
            if item is None or cancel_ev.is_set():
                raise _DownloadCancelled()
            url = item.resolved_url or item.url
            save_dir = Path(item.save_dir)
            _fs_mkdir(save_dir, parents=True, exist_ok=True)
            part_candidate = save_dir / f"{item.filename}.aetherpart"
            reserved = self._reserved_filenames(save_dir, download_id)
            can_resume = _fs_exists(part_candidate) and (item.downloaded_bytes > 0) and (
                item.filename.lower() not in reserved
            )
            if can_resume:
                target_path = save_dir / item.filename
            else:
                if item.filename.lower() not in reserved and _fs_exists(part_candidate):
                    try:
                        if _fs_stat(part_candidate).st_size == 0:
                            _safe_unlink(part_candidate)
                    except OSError:
                        pass
                target_path = _unique_target_path(save_dir, item.filename, reserved=reserved)
                item.filename = target_path.name
                item.downloaded_bytes = 0
                self.db.upsert_download(item)
            part_path = Path(f"{target_path}.aetherpart")
            self._active_part_paths[download_id] = part_path
            persisted_dl_bytes = max(0, int(item.downloaded_bytes or 0))

        def should_stop() -> bool:
            return pause_ev.is_set() or cancel_ev.is_set() or self._stop_manager.is_set()

        parsed = urlparse(url)
        host = parsed.hostname or ""
        # ftplib.FTP_TLS uses Explicit FTPS (AUTH TLS on port 21)
        port = parsed.port or 21
        remote_path = unquote(parsed.path)
        if "\r" in remote_path or "\n" in remote_path:
            raise ValueError("Invalid FTP remote path containing control characters")
        raw_part_sz = _fs_stat(part_path).st_size if _fs_exists(part_path) else 0
        # Never trust an inflated st_size from a crashed preallocation above persisted downloaded_bytes
        existing = min(raw_part_sz, persisted_dl_bytes) if (can_resume and persisted_dl_bytes > 0) else 0
        if raw_part_sz > existing and _fs_exists(part_path):
            try:
                os.truncate(os.fspath(_win_long_fs_path(part_path)), existing)
            except OSError:
                existing = 0

        is_ftps = parsed.scheme.lower() == "ftps"
        if is_ftps and _ResumingFTP_TLS is not ftplib.FTP:
            ftp = _ResumingFTP_TLS(implicit=(port == 990))
        else:
            ftp = ftplib.FTP()
        ftp_ok = False
        written = existing
        try:
            ftp.connect(host, port, timeout=20)
            ftp_user = unquote(parsed.username) if parsed.username else "anonymous"
            ftp_pass = unquote(parsed.password) if parsed.password else "anonymous@"
            ftp.login(ftp_user, ftp_pass)
            if hasattr(ftplib, "FTP_TLS") and isinstance(ftp, ftplib.FTP_TLS):
                ftp.prot_p()
            ftp.voidcmd("TYPE I")
            total_sz = 0
            try:
                sz = ftp.size(remote_path)
                if sz and sz > 0:
                    total_sz = int(sz)
            except Exception:
                pass

            if total_sz > 0:
                _ensure_disk_space(save_dir, total_sz, already_allocated=existing)
                if existing == total_sz:
                    written = existing
                    conn = None
                else:
                    if existing > total_sz:
                        existing = 0
                    conn = None
            else:
                conn = None

            if total_sz == 0 or existing < total_sz:
                use_rest = existing > 0
                try:
                    conn = ftp.transfercmd(f"RETR {remote_path}", rest=existing if use_rest else None)
                except ftplib.error_perm:
                    if use_rest:
                        existing = 0
                        use_rest = False
                        conn = ftp.transfercmd(f"RETR {remote_path}")
                    else:
                        raise
                written = existing
                meter = SpeedMeter()
                last_persist = time.monotonic()
                last_ui_tick = 0.0
                ftp_head_buf = bytearray()
                ftp_enc_done = use_rest
                stall_timeout_s = 25.0
                last_data_ts = time.monotonic()
                try:
                    try:
                        conn.settimeout(2.0)
                        if hasattr(socket, "IPPROTO_TCP") and hasattr(socket, "TCP_NODELAY"):
                            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                        if hasattr(socket, "SOL_SOCKET") and hasattr(socket, "SO_KEEPALIVE"):
                            conn.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
                        if sys.platform == "win32" and hasattr(socket, "SOL_SOCKET") and hasattr(socket, "SO_RCVBUF"):
                            conn.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2 * 1024 * 1024)
                    except OSError:
                        pass

                    if total_sz > 0 and not use_rest:
                        try:
                            pfd = os.open(os.fspath(_win_long_fs_path(part_path)), os.O_CREAT | os.O_RDWR | getattr(os, "O_BINARY", 0), 0o644)
                            try:
                                os.ftruncate(pfd, 0)
                                # Use keep_size=True (Linux FALLOC_FL_KEEP_SIZE) so a SIGKILL crash never leaves
                                # a zero-filled st_size == total_sz file that resume would promote as 100% completed!
                                _fast_preallocate(pfd, total_sz, keep_size=True)
                            finally:
                                os.close(pfd)
                        except OSError:
                            pass
                    mode = "ab" if use_rest else "wb"

                    ftp_wbuf = bytearray()
                    ftp_recv_buf = bytearray(524288)
                    ftp_recv_mv = memoryview(ftp_recv_buf)
                    last_ftp_flush = time.monotonic()

                    def _flush_ftp_buf(fp_obj: Any) -> None:
                        nonlocal written, last_ftp_flush
                        n_fb = len(ftp_wbuf)
                        if n_fb <= 0:
                            return
                        mv_f = memoryview(ftp_wbuf)
                        sent_f = 0
                        try:
                            while sent_f < n_fb:
                                wn = fp_obj.write(mv_f[sent_f:])
                                if not wn or wn <= 0:
                                    raise OSError("Short FTP write returned 0 bytes")
                                sent_f += wn
                        except OSError as io_exc:
                            written += sent_f
                            if _is_disk_full_error(io_exc):
                                raise _InsufficientDiskSpaceError(
                                    "Disk became full while writing FTP download — free up space and retry."
                                ) from io_exc
                            raise
                        finally:
                            mv_f.release()
                            ftp_wbuf.clear()
                        written += sent_f
                        last_ftp_flush = time.monotonic()

                    try:
                        with open(_win_long_fs_path(part_path), mode, buffering=0) as fp:
                            try:
                                while not should_stop():
                                    try:
                                        rate_bps_f = self._limiter._rate_bps
                                        read_cap_f = (
                                            max(16384, min(65536, rate_bps_f // 4))
                                            if rate_bps_f > 0
                                            else len(ftp_recv_mv)
                                        )
                                        if hasattr(conn, "recv_into"):
                                            n_rx = conn.recv_into(ftp_recv_mv[:read_cap_f])
                                            if n_rx <= 0:
                                                break
                                            rx_view = ftp_recv_mv[:n_rx]
                                        else:
                                            data = conn.recv(read_cap_f)
                                            if not data:
                                                break
                                            n_rx = len(data)
                                            rx_view = memoryview(data)
                                    except TimeoutError:
                                        if (time.monotonic() - last_data_ts) >= stall_timeout_s:
                                            raise RuntimeError("FTP transfer timed out while waiting for data")
                                        continue
                                    now = time.monotonic()
                                    last_data_ts = now
                                    self._limiter.consume(n_rx, should_stop)
                                    if should_stop():
                                        break
                                    ftp_wbuf.extend(rx_view)
                                    if not ftp_enc_done:
                                        need_fh = max(0, 8192 - len(ftp_head_buf))
                                        if need_fh > 0:
                                            ftp_head_buf.extend(rx_view[:need_fh])
                                        if len(ftp_head_buf) >= 64:
                                            res_enc = self._check_incoming_archive_bytes(
                                                download_id, bytes(ftp_head_buf), total_bytes=total_sz
                                            )
                                            if res_enc is not None or len(ftp_head_buf) >= 8192:
                                                ftp_enc_done = True
                                    buffered_total = written + len(ftp_wbuf)
                                    if (
                                        len(ftp_wbuf) >= self._limiter.effective_flush_bytes(buffered_total)
                                        or (now - last_ftp_flush) >= 0.1
                                    ):
                                        _flush_ftp_buf(fp)
                                    meter.record(n_rx, now)
                                    cur_done = written + len(ftp_wbuf)
                                    if (now - last_ui_tick) >= 0.1 or (total_sz > 0 and cur_done >= total_sz):
                                        last_ui_tick = now
                                        bps = meter.sample(now)
                                        eta = int((total_sz - cur_done) / bps) if (total_sz > cur_done and bps > 1) else 0
                                        persist_ftp: tuple[int, int, float, int] | None = None
                                        with self._lock:
                                            self._last_progress_ts[download_id] = now
                                            it = self._items.get(download_id)
                                            if it and it.status == "downloading" and not should_stop():
                                                it.downloaded_bytes = cur_done
                                                if total_sz > 0:
                                                    it.total_bytes = total_sz
                                                it.speed_bps = bps
                                                it.eta_seconds = eta
                                                if now - last_persist >= 1.5:
                                                    last_persist = now
                                                    persist_ftp = (it.total_bytes, it.downloaded_bytes, it.speed_bps, it.eta_seconds)
                                        if persist_ftp is not None:
                                            self.db.update_download_progress(
                                                download_id,
                                                total_bytes=persist_ftp[0],
                                                downloaded_bytes=persist_ftp[1],
                                                speed_bps=persist_ftp[2],
                                                eta_seconds=persist_ftp[3],
                                            )
                                        self._emit_update()
                                _flush_ftp_buf(fp)
                            finally:
                                if ftp_wbuf:
                                    try:
                                        _flush_ftp_buf(fp)
                                    except Exception:
                                        pass
                    finally:
                        ftp_recv_mv.release()
                finally:
                    unwrap_fn = getattr(conn, "unwrap", None)
                    if callable(unwrap_fn):
                        try:
                            conn = unwrap_fn() or conn
                        except Exception:
                            pass
                    try:
                        conn.close()
                    except Exception:
                        pass
                if not should_stop():
                    try:
                        ftp.voidresp()
                    except Exception as vexc:
                        if total_sz == 0:
                            raise RuntimeError(f"FTP transfer interrupted before completion: {vexc}") from vexc
            if not should_stop() and not (total_sz > 0 and written < total_sz):
                ftp_ok = True
        finally:
            try:
                ftp.close()
            except Exception:
                pass
            if not ftp_ok or should_stop():
                if _fs_exists(part_path):
                    try:
                        if _fs_stat(part_path).st_size == 0:
                            _safe_unlink(part_path)
                    except OSError:
                        pass
                if not cancel_ev.is_set():
                    try:
                        final_part_sz = _fs_stat(part_path).st_size if _fs_exists(part_path) else 0
                    except OSError:
                        final_part_sz = 0
                    with self._lock:
                        it_sync = self._items.get(download_id)
                        if it_sync is not None and final_part_sz != it_sync.downloaded_bytes:
                            it_sync.downloaded_bytes = final_part_sz
                            self.db.upsert_download(it_sync)

        if cancel_ev.is_set():
            raise _DownloadCancelled()
        if pause_ev.is_set() or self._stop_manager.is_set():
            raise _DownloadPaused()
        if total_sz > 0 and written < total_sz:
            raise RuntimeError(f"Incomplete FTP stream ({written} / {total_sz} bytes received)")

        with self._lock:
            latest = self._items.get(download_id)
            if latest is None or cancel_ev.is_set():
                raise _DownloadCancelled()
            target_path = Path(latest.save_dir) / latest.filename
        renamed_part = Path(f"{target_path}.aetherpart")
        src_part = renamed_part if _fs_exists(renamed_part) else part_path
        if _fs_exists(target_path) and src_part.resolve() != target_path.resolve():
            with self._lock:
                if cancel_ev.is_set() or download_id not in self._items:
                    raise _DownloadCancelled()
                reserved = self._reserved_filenames(target_path.parent, download_id)
                target_path = _unique_target_path(target_path.parent, target_path.name, reserved=reserved)
                latest_r = self._items.get(download_id)
                if latest_r:
                    latest_r.filename = target_path.name
        _safe_replace(src_part, target_path)
        return target_path

    def _download_ytdlp(
        self,
        download_id: str,
        pause_ev: threading.Event,
        cancel_ev: threading.Event,
        *,
        proxy_url: str | None = None,
        local_address: str | None = None,
    ) -> Path:
        yt_dlp = _get_yt_dlp()
        if yt_dlp is None:
            raise RuntimeError("yt-dlp is not installed")

        with self._lock:
            item = self._items.get(download_id)
            if item is None or cancel_ev.is_set():
                raise _DownloadCancelled()
            url = item.url
            save_dir = _safe_host_path(item.save_dir)
            if not (os.name == "nt" and "nt" not in sys.builtin_module_names and re.match(r"^(?:\\\\\?\\)?[A-Za-z]:[\\/]|^\\\\", str(item.save_dir))):
                _fs_mkdir(save_dir, parents=True, exist_ok=True)
            fmt_choice = item.format_id
            ydl_format_spec = item.ydl_format_spec
            container = item.container
            is_live = item.is_live
            live_from_start = item.live_from_start
            raw_clean = sanitize_filename(item.filename, "media", unquote_name=False)
            raw_low = raw_clean.lower()
            base_stem = raw_clean
            for known_ext in _KNOWN_MEDIA_EXTS:
                if raw_low.endswith(known_ext):
                    base_stem = raw_clean[: -len(known_ext)]
                    break
            reserved = self._reserved_filenames(save_dir, download_id)
            ext_hint = ".mp3" if fmt_choice == "audio_mp3" else ".flac" if fmt_choice == "audio_flac" else (
                f".{container}" if container in ("mp4", "webm", "mkv") else ".mp4"
            )
            # Check if we are resuming existing yt-dlp .part/.ytdl or completed adaptive `.fNNN.*` stream files
            existing_part_bytes = 0
            try:
                prefix_dot = f"{base_stem}."
                for p in save_dir.iterdir():
                    if not _fs_is_file(p) or not p.name.startswith(prefix_dot):
                        continue
                    tail_n = p.name[len(prefix_dot):]
                    if p.name.endswith((".part", ".ytdl")) or re.match(r"^f\d+\.", tail_n):
                        existing_part_bytes += _fs_stat(p).st_size
            except OSError:
                existing_part_bytes = 0
            can_reuse_stem = existing_part_bytes > 0 and f"{base_stem}{ext_hint}".lower() not in reserved
            if can_reuse_stem:
                unique_hint = save_dir / f"{base_stem}{ext_hint}"
                stem = base_stem
            else:
                # Cap yt-dlp stem to <= 190 UTF-8 bytes so yt-dlp's `.f251.webm.part` / `.temp.mkv` suffixes never hit ENAMETOOLONG
                capped_base = base_stem.encode("utf-8")[:190].decode("utf-8", errors="ignore").rstrip(" .") or "media"
                unique_hint = _unique_target_path(save_dir, f"{capped_base}{ext_hint}", reserved=reserved)
                stem = unique_hint.name[: -len(ext_hint)]
                item.filename = unique_hint.name
                self.db.upsert_download(item)
            fallback_filename = item.filename
            self._ytdlp_stems[download_id] = (save_dir, stem)
            cookies_browser = self.settings.cookies_browser
            cookies_file = self.settings.cookies_file
            known_total = item.total_bytes

        if known_total > 0:
            _ensure_disk_space(save_dir, known_total, already_allocated=existing_part_bytes)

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

        norm_save_dir = _norm_cli_path(save_dir)
        safe_dir_tmpl = norm_save_dir.replace("%", "%%")
        safe_stem_tmpl = stem.replace("%", "%%")
        is_win_tmpl = bool(re.match(r"^[A-Za-z]:[\\/]", norm_save_dir) or norm_save_dir.startswith("\\\\"))
        join_fn = ntpath.join if is_win_tmpl else os.path.join
        outtmpl = join_fn(safe_dir_tmpl, f"{safe_stem_tmpl}.%(ext)s")
        final_filepath: list[str] = []
        last_persist = [time.monotonic()]
        last_ydl_ui_tick = [0.0]
        stream_done_by_file: dict[str, int] = {}
        stream_total_by_file: dict[str, int] = {}
        ydl_state_lock = threading.Lock()

        def ydl_stop() -> bool:
            return cancel_ev.is_set() or pause_ev.is_set() or self._stop_manager.is_set()

        def progress_hook(d: dict[str, Any]) -> None:
            if cancel_ev.is_set():
                raise _DownloadCancelled()
            if pause_ev.is_set() or self._stop_manager.is_set():
                raise _DownloadPaused()

            status = d.get("status")
            fn_key = str(d.get("filename") or d.get("tmpfilename") or "main")
            if status == "downloading":
                downloaded = int(d.get("downloaded_bytes") or 0)
                total = int(d.get("total_bytes") or d.get("total_bytes_estimate") or 0)
                speed = float(d.get("speed") or 0.0)
                eta = int(d.get("eta") or 0)
                with ydl_state_lock:
                    # First sight of a file key: seed the baseline so a resumed `.part` (resume_len + block) is
                    # never charged to the global limiter in one burst (stalling every concurrent download).
                    prev_done = stream_done_by_file.get(fn_key, downloaded)
                    delta = max(0, downloaded - prev_done)
                    stream_done_by_file[fn_key] = max(prev_done, downloaded)
                    if total > 0:
                        stream_total_by_file[fn_key] = total
                    agg_done = sum(stream_done_by_file.values())
                    agg_total = sum(stream_total_by_file.values())
                if delta > 0:
                    if self._limiter._rate_bps > 0:
                        # Clear throttledratelimit dynamically if the user enabled a speed cap mid-download
                        if active_ydl_ref[0] is not None:
                            try:
                                active_ydl_ref[0].params["throttledratelimit"] = None
                            except Exception:
                                pass
                        self._limiter.consume(delta, ydl_stop)
                    if cancel_ev.is_set():
                        raise _DownloadCancelled()
                    if pause_ev.is_set() or self._stop_manager.is_set():
                        raise _DownloadPaused()
                now = time.monotonic()
                with ydl_state_lock:
                    if (now - last_ydl_ui_tick[0]) < 0.1 and (agg_total <= 0 or agg_done < agg_total):
                        return
                    last_ydl_ui_tick[0] = now
                persist_yd: tuple[int, int, float, int] | None = None
                with self._lock:
                    self._last_progress_ts[download_id] = now
                    it = self._items.get(download_id)
                    if it and it.status == "downloading" and not ydl_stop():
                        it.downloaded_bytes = agg_done
                        if agg_total > 0:
                            it.total_bytes = max(agg_total, agg_done)
                        it.speed_bps = speed
                        it.eta_seconds = eta
                        if now - last_persist[0] >= 1.5:
                            last_persist[0] = now
                            persist_yd = (it.total_bytes, it.downloaded_bytes, it.speed_bps, it.eta_seconds)
                if persist_yd is not None:
                    self.db.update_download_progress(
                        download_id,
                        total_bytes=persist_yd[0],
                        downloaded_bytes=persist_yd[1],
                        speed_bps=persist_yd[2],
                        eta_seconds=persist_yd[3],
                    )
                self._emit_update()
            elif status == "finished":
                fn = d.get("filename")
                with ydl_state_lock:
                    if fn:
                        final_filepath.append(str(fn))
                    fin_bytes = int(d.get("total_bytes") or d.get("downloaded_bytes") or stream_done_by_file.get(fn_key, 0))
                    if fin_bytes > 0:
                        stream_done_by_file[fn_key] = fin_bytes
                        stream_total_by_file[fn_key] = fin_bytes

        def postprocessor_hook(d: dict[str, Any]) -> None:
            if cancel_ev.is_set():
                raise _DownloadCancelled()
            if pause_ev.is_set() or self._stop_manager.is_set():
                raise _DownloadPaused()
            if d.get("status") == "started":
                with self._lock:
                    it = self._items.get(download_id)
                    if it:
                        it.speed_bps = 0.0
                        it.eta_seconds = 0
                self._emit_update()
            info = d.get("info_dict") or {}
            fp = info.get("filepath")
            if fp:
                with ydl_state_lock:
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
            "retries": 10,
            "fragment_retries": 10,
            "buffersize": 65536 if self._limiter._rate_bps > 0 else 1048576,
            "resize_buffer": False,
            "continuedl": True,
            "socket_timeout": 30,
            "js_runtimes": detect_js_runtimes(),
            "remote_components": ["ejs:github"],
        }
        if postprocessors:
            ydl_opts["postprocessor_args"] = {"ffmpeg": ["-threads", "0"]}
        if not fmt_choice.startswith("audio_") and not is_live and ffmpeg_ok and container in ("mp4", "webm", "mkv"):
            ydl_opts["merge_output_format"] = container
        if ffmpeg_ok:
            ffmpeg_bin = find_binary("ffmpeg")
            if ffmpeg_bin:
                ydl_opts["ffmpeg_location"] = ffmpeg_bin
        frag_conns = max(1, min(int(self.settings.chunks_per_download), 16))
        if is_live:
            ydl_opts["hls_use_mpegts"] = True
            ydl_opts["hls_prefer_native"] = True
            if live_from_start:
                ydl_opts["live_from_start"] = True
                if frag_conns > 1:
                    ydl_opts["concurrent_fragment_downloads"] = frag_conns
        else:
            # 10 MiB HTTP chunks bypass GoogleVideo/YouTube single-stream throttling
            ydl_opts["http_chunk_size"] = 10 * 1024 * 1024
            if self._limiter._rate_bps <= 0:
                # Re-extract/reconnect automatically if YouTube/CDN throttles a stream below 100 KB/s
                ydl_opts["throttledratelimit"] = 100 * 1024
            if frag_conns > 1:
                ydl_opts["concurrent_fragment_downloads"] = frag_conns

        cookie_opts = ydl_cookie_opts(cookies_browser, cookies_file)
        if cookie_opts:
            ydl_opts.update(cookie_opts)
        norm_ydl_proxy = normalize_proxy_url(proxy_url)
        clean_ydl_local = str(local_address or "").strip()
        if norm_ydl_proxy and not is_loopback_url(url):
            ydl_opts["proxy"] = norm_ydl_proxy
        else:
            # Direct mode ignores stale HTTP_PROXY/HTTPS_PROXY env vars
            ydl_opts["proxy"] = ""
            if clean_ydl_local and not is_loopback_url(url):
                ydl_opts["source_address"] = clean_ydl_local

        active_ydl_ref: list[Any] = [None]

        def run_ydl(opts: dict[str, Any]) -> None:
            with ydl_state_lock:
                stream_done_by_file.clear()
                stream_total_by_file.clear()
                final_filepath.clear()
            with yt_dlp.YoutubeDL(opts) as ydl:
                # Content-addressed cookie snapshots in runs/ are shared across concurrent workers: never rewrite/truncate!
                ydl.save_cookies = lambda: None
                active_ydl_ref[0] = ydl
                try:
                    info = ydl.extract_info(url, download=True)
                finally:
                    active_ydl_ref[0] = None
                with ydl_state_lock:
                    if info and not final_filepath:
                        prepared = ydl.prepare_filename(info)
                        final_filepath.append(prepared)

        try:
            run_ydl(ydl_opts)
        except (_DownloadCancelled, _DownloadPaused, _InsufficientDiskSpaceError):
            raise
        except Exception as first_exc:
            if _is_disk_full_error(first_exc) or "no space left on device" in str(first_exc).lower():
                raise _InsufficientDiskSpaceError(
                    "Disk became full while writing media download — free up space and retry."
                ) from first_exc
            # If live_from_start was unsupported by the broadcast, retry from current live edge
            if (
                is_live
                and ydl_opts.get("live_from_start")
                and not cancel_ev.is_set()
                and not pause_ev.is_set()
                and not self._stop_manager.is_set()
            ):
                retry_live = {
                    k: v for k, v in ydl_opts.items()
                    if k not in ("live_from_start", "concurrent_fragment_downloads")
                }
                try:
                    run_ydl(retry_live)
                    first_exc = None  # type: ignore[assignment]
                except (_DownloadCancelled, _DownloadPaused, _InsufficientDiskSpaceError):
                    raise
                except Exception as exc2:
                    first_exc = exc2
            if first_exc is not None:
                low_err = f"{logger.last_error} {first_exc}".lower()
                is_permanent_missing = any(
                    tok in low_err for tok in ("http error 404", "video unavailable", "not found", "no space left")
                )
                # If cookies triggered a session/challenge failure on a public stream, retry once without cookies
                if (
                    cookie_opts
                    and not is_permanent_missing
                    and not cancel_ev.is_set()
                    and not pause_ev.is_set()
                    and not self._stop_manager.is_set()
                ):
                    no_ck_opts = {
                        k: v for k, v in ydl_opts.items() if k not in ("cookiefile", "cookiesfrombrowser")
                    }
                    no_ck_opts.pop("live_from_start", None)
                    try:
                        run_ydl(no_ck_opts)
                        first_exc = None  # type: ignore[assignment]
                    except (_DownloadCancelled, _DownloadPaused, _InsufficientDiskSpaceError):
                        raise
                    except Exception:
                        pass
            if first_exc is not None:
                raise RuntimeError(logger.last_error or str(first_exc)) from first_exc

        with ydl_state_lock:
            last_fp = final_filepath[-1] if final_filepath else ""
        if last_fp:
            if "nt" not in sys.builtin_module_names and last_fp.startswith("\\") and not last_fp.startswith("\\\\"):
                last_fp = last_fp.replace("\\", "/")
            from pathlib import PosixPath

            candidate = PosixPath(last_fp) if "nt" not in sys.builtin_module_names else Path(last_fp)
            if fmt_choice == "audio_mp3":
                mp3_cand = candidate.with_suffix(".mp3")
                if _fs_exists(mp3_cand):
                    return mp3_cand
            elif fmt_choice == "audio_flac":
                flac_cand = candidate.with_suffix(".flac")
                if _fs_exists(flac_cand):
                    return flac_cand
            if _fs_exists(candidate):
                return candidate
            for alt_ext in (".ts", ".mp4", ".webm", ".mkv", ".m4a", ".opus", ".ogg", ".wav"):
                alt = candidate.with_suffix(alt_ext)
                if _fs_exists(alt):
                    return alt
        return save_dir / fallback_filename
