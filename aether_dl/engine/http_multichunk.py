# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Parallel Range multi-chunk HTTP engine and Stream-First dynamic mid-stream splitting engine mixin."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import re
import threading
import time
from typing import Any, Callable
from urllib.parse import urlparse

import httpx

from ..fs_io import (
    _DownloadCancelled,
    _DownloadPaused,
    _InsufficientDiskSpaceError,
    _fs_mkdir,
    _is_disk_full_error,
    _pread_bytes,
    _safe_unlink,
    _unique_target_path,
    _win_long_fs_path,
)
from ..mega_engine import parse_retry_after_header
from ..net_utils import (
    _infer_cffi_impersonate,
    _url_origin_tuple,
    apply_stream_tcp_nodelay,
    has_curl_cffi,
    infer_category,
    is_loopback_url,
    make_cffi_http_client,
    merge_cookie_header_into_jar,
    parse_content_disposition,
)
from .chunk_coordinator import ChunkPoolCoordinator
from .constants import (
    CHUNK_THRESHOLD_BYTES,
    HTTP_SLICE_THROTTLED,
    MAX_CHUNK_RETRIES,
    MAX_CHUNKS_PER_DOWNLOAD,
    QUOTA_FLUSH_BYTES,
    SINGLE_CONNECTION_HOSTS,
    _DownshiftToSingleStream,
    _HtmlResponseError,
    _PermanentHttpError,
    _QuotaCooldownError,
    _host_matches_token,
)
from .hooks import (
    _ensure_disk_space,
    _fast_preallocate,
    _get_o_binary,
    _is_http_client_mocked,
    _try_bisect_straggler,
    make_http_client,
)
from .limiter import SpeedMeter


class _HttpMultiChunkMixin:
    """Executes parallel Range multi-chunk transfers and Stream-First dynamic mid-stream splitting."""

    def _persist_bisected_chunks(
        self,
        download_id: str,
        total_bytes: int,
        snap_chunks: list[dict[str, int]],
        done_now: int,
        last_persist: list[float],
        should_abort_fn: Callable[[], bool],
    ) -> None:
        now_b = time.monotonic()
        bps_b = 0.0
        eta_b = 0
        should_persist = False
        with self._lock:
            it_b = self._items.get(download_id)
            if it_b and it_b.status == "downloading" and not should_abort_fn():
                it_b.chunks = snap_chunks
                it_b.downloaded_bytes = done_now
                bps_b = float(it_b.speed_bps or 0.0)
                eta_b = int(it_b.eta_seconds or 0)
                # Debounce rapid end-game bisection SQLite commits to >= 0.5s (immediate on initial split)
                if (now_b - last_persist[0]) >= 0.5 or len(snap_chunks) <= 2:
                    last_persist[0] = now_b
                    should_persist = True
        if not should_persist:
            return
        try:
            self.db.update_download_progress(
                download_id,
                total_bytes=total_bytes,
                downloaded_bytes=done_now,
                speed_bps=bps_b,
                eta_seconds=eta_b,
                chunks=snap_chunks,
            )
        except Exception:
            pass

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
        proxy_url: str | None = None,
        local_address: str | None = None,
        force_cffi: bool = False,
    ) -> None:
        num_chunks = max(1, min(MAX_CHUNKS_PER_DOWNLOAD, int(num_chunks or 1)))
        if cancel_ev.is_set():
            raise _DownloadCancelled()
        if pause_ev.is_set() or self._stop_manager.is_set():
            raise _DownloadPaused()

        with self._lock:
            item = self._items.get(download_id)
            if item is None or cancel_ev.is_set():
                raise _DownloadCancelled()
            saved_chunks = [dict(c) for c in item.chunks] if item.chunks else []
            if_range_val = item.etag or item.last_modified

        _mc_part_long = _win_long_fs_path(part_path)
        part_size = os.stat(_mc_part_long).st_size if os.path.exists(_mc_part_long) else -1
        # When upgrading a resumed single-stream file to multi-chunk, part_size may be < total_bytes
        reuse_chunks = self._chunks_valid_for_file(saved_chunks, total_bytes, part_size)
        if not reuse_chunks and saved_chunks and 0 < part_size < total_bytes:
            # Allow upgraded contiguous-prefix saved_chunks created by _download_http
            first_ch = next((c for c in saved_chunks if int(c.get("start", -1)) == 0), saved_chunks[0])
            upper_untouched = all(
                c.get("current", 0) == c.get("start", 0)
                for c in saved_chunks
                if int(c.get("start", 0)) > 0
            )
            if (
                self._chunks_valid_for_file(saved_chunks, total_bytes, total_bytes)
                and first_ch.get("current", 0) == part_size
                and upper_untouched
            ):
                reuse_chunks = True
        if reuse_chunks:
            chunks = saved_chunks
        else:
            chunks = []
            step = total_bytes // num_chunks
            for idx in range(num_chunks):
                start = idx * step
                end = (total_bytes - 1) if idx == num_chunks - 1 else (start + step - 1)
                chunks.append({"id": idx, "start": start, "end": end, "current": start})
            with self._lock:
                it_init = self._items.get(download_id)
                if it_init:
                    it_init.chunks = chunks
                    self.db.upsert_download(it_init)
            self._emit_update(force=True)

        initial_done = sum(c["current"] - c["start"] for c in chunks)
        _fs_mkdir(part_path.parent, parents=True, exist_ok=True)
        if cancel_ev.is_set():
            raise _DownloadCancelled()
        fd: int | None = None
        try:
            fd = os.open(os.fspath(_win_long_fs_path(part_path)), os.O_CREAT | os.O_RDWR | _get_o_binary(), 0o644)
            _fast_preallocate(fd, total_bytes)
        except Exception:
            if not reuse_chunks:
                if fd is not None:
                    try:
                        os.ftruncate(fd, 0)
                    except OSError:
                        pass
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                    fd = None
                try:
                    _safe_unlink(part_path)
                except OSError:
                    pass
                with self._lock:
                    it_cl = self._items.get(download_id)
                    if it_cl:
                        it_cl.chunks = []
                        it_cl.downloaded_bytes = 0
                        self.db.upsert_download(it_cl)
            elif fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            raise
        try:

            chunk_lock = threading.Lock()
            io_fallback_lock = threading.Lock()
            meter = SpeedMeter()
            last_persist = [time.monotonic()]
            last_quota_flush = [time.monotonic()]
            worker_errors: list[Exception] = []
            mc_head_buf = bytearray()
            mc_head_done = [False]
            mc_tail_ready = [False]
            mc_tail_done = [False]
            downshift_ev = threading.Event()
            downshift_meta: dict[str, Any] = {"status_code": 0, "preserve_range": True}
            abort_ev = threading.Event()
            monitor_stop = threading.Event()
            fallback_host = host_key or (urlparse(url).hostname or "").lower() or "http"

            active_ids_init = [i for i in range(len(chunks)) if chunks[i]["current"] <= chunks[i]["end"]]
            pre_bisected = False
            while reuse_chunks and len(active_ids_init) < num_chunks:
                new_init_c = _try_bisect_straggler(chunks)
                if new_init_c is None:
                    break
                active_ids_init.append(new_init_c)
                pre_bisected = True
            if pre_bisected:
                with self._lock:
                    it_pb = self._items.get(download_id)
                    if it_pb:
                        it_pb.chunks = [dict(ch) for ch in chunks]
                        self.db.upsert_download(it_pb)
            initial_workers = active_ids_init[: max(1, num_chunks)]
            coord = ChunkPoolCoordinator(
                chunks,
                lock=chunk_lock,
                initial_workers=initial_workers,
                pending_chunks=active_ids_init[len(initial_workers) :],
            )
            alive_workers = coord.alive_workers
            work_cond = coord.cond
            healthy_workers: set[int] = set()
            ever_healthy: set[int] = set()
            peak_healthy = [0]
            rejected_workers: set[int] = set()
            hit_concurrency_cap = [False]
            bisect_rejected = [False]
            range_proven_persisted = [False]
            first_206_ev = threading.Event()
            all_rejected_ev = threading.Event()
            active_initial = len(initial_workers)
            base_hdrs, eff_cookies = merge_cookie_header_into_jar(
                self._http_headers(url, extra_headers), cookies, url
            )
            mc_pool_limits = httpx.Limits(
                max_connections=max(8, num_chunks * 2),
                max_keepalive_connections=max(4, num_chunks),
                keepalive_expiry=30.0,
            )

            def chunk_stop() -> bool:
                return should_stop() or downshift_ev.is_set() or abort_ev.is_set()

            def _maybe_check_mc_tail() -> None:
                with chunk_lock:
                    if mc_tail_done[0] or not mc_tail_ready[0] or chunks[0]["current"] < min(8192, total_bytes):
                        return
                    mc_tail_done[0] = True
                try:
                    head_sample = _pread_bytes(fd, min(8192, total_bytes), 0, fallback_lock=io_fallback_lock)
                    tail_len = min(65536, total_bytes)
                    tail_sample = _pread_bytes(fd, tail_len, max(0, total_bytes - tail_len), fallback_lock=io_fallback_lock)
                    self._check_incoming_archive_bytes(
                        download_id, head_sample, tail_bytes=tail_sample, total_bytes=total_bytes
                    )
                except OSError:
                    pass

            with self._lock:
                it_orig = self._items.get(download_id)
                orig_url_mc = (it_orig.url or "") if it_orig is not None else ""
            use_cffi_mc = has_curl_cffi() and (
                force_cffi or self._should_use_cffi_tls(orig_url_mc, url, host_key)
            )
            eff_mc_imp = _infer_cffi_impersonate((extra_headers or {}).get("User-Agent"))
            initial_chunk_count = len(chunks)

            def _open_mc_client() -> Any:
                if use_cffi_mc:
                    return make_cffi_http_client(
                        proxy_url=proxy_url,
                        local_address=local_address,
                        target_url=url,
                        follow_redirects=True,
                        timeout=httpx.Timeout(30.0, connect=10.0),
                        cookies=eff_cookies,
                        impersonate=eff_mc_imp,
                    )
                return make_http_client(
                    proxy_url=proxy_url,
                    local_address=local_address,
                    target_url=url,
                    follow_redirects=True,
                    timeout=httpx.Timeout(30.0, connect=10.0),
                    limits=mc_pool_limits,
                    cookies=eff_cookies,
                )

            def download_chunk(worker_id: int) -> None:
                chunk_idx: int | None = worker_id
                try:
                    with _open_mc_client() as client:
                        while chunk_idx is not None and not chunk_stop():
                            with chunk_lock:
                                c = chunks[chunk_idx]
                            attempt = 0
                            steal_retry = 0
                            sole_retry = 0
                            yielded_chunk = False

                            def _yield_chunk_to_survivors() -> bool:
                                assert chunk_idx is not None
                                with chunk_lock:
                                    if not coord.yield_chunk_to_peer_locked(
                                        worker_id,
                                        chunk_idx,
                                        allow=bool(ever_healthy),
                                    ):
                                        return False
                                    hit_concurrency_cap[0] = True
                                    if chunk_idx >= initial_chunk_count:
                                        bisect_rejected[0] = True
                                try:
                                    client.close()
                                except Exception:
                                    pass
                                coord.notify_all()
                                return True

                            cold_retry = 0
                            while True:
                                with chunk_lock:
                                    pos = c["current"]
                                    end = c["end"]
                                if pos > end or chunk_stop():
                                    break
                                req_end = end
                                headers = dict(base_hdrs)
                                headers["Range"] = f"bytes={pos}-{req_end}"
                                if if_range_val and reuse_chunks:
                                    headers["If-Range"] = if_range_val
                                marked_healthy = False
                                try:
                                    with client.stream("GET", url, headers=headers) as resp:
                                        apply_stream_tcp_nodelay(
                                            resp,
                                            stop_check=chunk_stop,
                                            stall_timeout_fn=lambda: 10.0 if len(healthy_workers) > 1 else 30.0,
                                        )
                                        if resp.status_code == 509 or (
                                            resp.status_code == 429 and (resp.headers.get("retry-after") or resp.headers.get("x-mega-time-left"))
                                        ):
                                            hdrs = dict(resp.headers)
                                            wait_s, exact_hdr = parse_retry_after_header(hdrs)
                                            if resp.status_code == 429 and exact_hdr and wait_s < 60:
                                                if chunk_idx >= initial_chunk_count and _yield_chunk_to_survivors():
                                                    yielded_chunk = True
                                                    return
                                                if attempt < 2:
                                                    attempt += 1
                                                    self._sleep_interruptible(float(wait_s), chunk_stop)
                                                    continue
                                                if _yield_chunk_to_survivors():
                                                    yielded_chunk = True
                                                    return
                                            raise _QuotaCooldownError(
                                                wait_s,
                                                fallback_host,
                                                f"Host quota / rate limit reached (HTTP {resp.status_code})",
                                                exact=exact_hdr,
                                            )
                                        # Include 410 in multi-chunk downshift so _execute_multi_chunk_with_stepdown can
                                        # refresh expired temporary URLs once before raising _PermanentHttpError (single-chunk raises at L443).
                                        if resp.status_code in (503, 429, 403, 502, 410) and num_chunks > 1:
                                            with chunk_lock:
                                                was_self_healthy = worker_id in ever_healthy
                                                sole_survivor_ok = bool(ever_healthy) and len(alive_workers - {worker_id}) == 0
                                            max_steal_retries = 2 if sole_survivor_ok else 1
                                            if (was_self_healthy or sole_survivor_ok) and steal_retry < max_steal_retries and not chunk_stop():
                                                steal_retry += 1
                                                self._sleep_interruptible(0.08 * steal_retry, chunk_stop)
                                                continue
                                            with chunk_lock:
                                                already_ok = bool(ever_healthy)
                                                other_alive = len(alive_workers - {worker_id}) > 0
                                                if not already_ok:
                                                    rejected_workers.add(worker_id)
                                                    if len(rejected_workers) >= max(1, active_initial):
                                                        all_rejected_ev.set()
                                            if not already_ok and other_alive:
                                                deadline_w = time.monotonic() + 0.35
                                                while time.monotonic() < deadline_w and not (
                                                    first_206_ev.is_set() or all_rejected_ev.is_set() or chunk_stop()
                                                ):
                                                    time.sleep(0.01)
                                            if _yield_chunk_to_survivors():
                                                yielded_chunk = True
                                                return
                                            with chunk_lock:
                                                now_sole = bool(ever_healthy) and len(alive_workers - {worker_id}) == 0
                                            if now_sole and sole_retry < 2 and not chunk_stop():
                                                sole_retry += 1
                                                self._sleep_interruptible(0.10 * sole_retry, chunk_stop)
                                                continue
                                            with chunk_lock:
                                                if not downshift_ev.is_set():
                                                    downshift_meta["status_code"] = resp.status_code
                                                    downshift_meta["preserve_range"] = True
                                                    downshift_ev.set()
                                                work_cond.notify_all()
                                            return
                                        if resp.status_code == 200 and num_chunks > 1 and (
                                            pos > 0 or end < (total_bytes - 1) or (if_range_val and reuse_chunks)
                                        ):
                                            with chunk_lock:
                                                if not downshift_ev.is_set():
                                                    downshift_meta["status_code"] = 200
                                                    is_if_range_200 = bool(if_range_val and reuse_chunks)
                                                    downshift_meta["if_range_mismatch"] = is_if_range_200
                                                    downshift_meta["preserve_range"] = is_if_range_200
                                                    if is_if_range_200:
                                                        cl_new = (resp.headers.get("content-length") or "").strip()
                                                        if cl_new.isdigit() and int(cl_new) > 0:
                                                            downshift_meta["new_total_bytes"] = int(cl_new)
                                                        new_et = (resp.headers.get("etag") or "").strip()
                                                        new_lm = (resp.headers.get("last-modified") or "").strip()
                                                        if new_et and not new_et.startswith("W/"):
                                                            downshift_meta["new_etag"] = new_et
                                                        if new_lm:
                                                            downshift_meta["new_last_modified"] = new_lm
                                                    downshift_ev.set()
                                                work_cond.notify_all()
                                            return
                                        if resp.status_code == 407 and proxy_url:
                                            raise httpx.ProxyError("HTTP 407 Proxy Authentication Required")
                                        if resp.status_code in (400, 401, 404, 410, 451):
                                            raise _PermanentHttpError(f"HTTP {resp.status_code} on chunk {chunk_idx}")
                                        if resp.status_code not in (200, 206):
                                            raise RuntimeError(f"HTTP {resp.status_code} on chunk {chunk_idx}")
                                        if resp.status_code == 206:
                                            cr = resp.headers.get("content-range") or ""
                                            m_cr = re.match(r"bytes\s+(\d+)-[^/]*(?:/(\d+|\*))?", cr, re.IGNORECASE)
                                            if m_cr is None:
                                                with chunk_lock:
                                                    if not downshift_ev.is_set():
                                                        downshift_meta["status_code"] = 206
                                                        downshift_meta["preserve_range"] = False
                                                        downshift_ev.set()
                                                    work_cond.notify_all()
                                                return
                                            cr_tot = int(m_cr.group(2)) if (m_cr.group(2) and m_cr.group(2).isdigit()) else 0
                                            if cr_tot > 0 and total_bytes > 0 and cr_tot != total_bytes:
                                                with chunk_lock:
                                                    if not downshift_ev.is_set():
                                                        downshift_meta["status_code"] = 206
                                                        downshift_meta["if_range_mismatch"] = True
                                                        downshift_meta["preserve_range"] = True
                                                        downshift_meta["new_total_bytes"] = cr_tot
                                                        new_et = (resp.headers.get("etag") or "").strip()
                                                        new_lm = (resp.headers.get("last-modified") or "").strip()
                                                        if new_et and not new_et.startswith("W/"):
                                                            downshift_meta["new_etag"] = new_et
                                                        if new_lm:
                                                            downshift_meta["new_last_modified"] = new_lm
                                                        downshift_ev.set()
                                                    work_cond.notify_all()
                                                return
                                            if int(m_cr.group(1)) != pos:
                                                with chunk_lock:
                                                    if not downshift_ev.is_set():
                                                        downshift_meta["status_code"] = 206
                                                        downshift_meta["preserve_range"] = False
                                                        downshift_ev.set()
                                                    work_cond.notify_all()
                                                return
                                        if expect_file:
                                            ctype = (resp.headers.get("content-type") or "").lower()
                                            cdisp = (resp.headers.get("content-disposition") or "").lower()
                                            if "text/html" in ctype and "attachment" not in cdisp:
                                                raise _HtmlResponseError(
                                                    "Host returned a webpage instead of the file (login, quota, or verification gate) — click 'Verify in App' to download."
                                                )
                                        if resp.status_code == 206:
                                            need_persist_sr = False
                                            with chunk_lock:
                                                healthy_workers.add(worker_id)
                                                ever_healthy.add(worker_id)
                                                peak_healthy[0] = max(peak_healthy[0], len(healthy_workers))
                                                first_206_ev.set()
                                                if not range_proven_persisted[0]:
                                                    range_proven_persisted[0] = True
                                                    need_persist_sr = True
                                            if need_persist_sr:
                                                with self._lock:
                                                    it_sr = self._items.get(download_id)
                                                    if it_sr and not it_sr.supports_range:
                                                        it_sr.supports_range = True
                                            marked_healthy = True
                                        skip_bytes = pos if resp.status_code == 200 else 0
                                        wbuf = bytearray()
                                        last_flush = time.monotonic()

                                        def _on_mc_head_written(prev_pos: int, written: bytes) -> None:
                                            if chunk_idx == 0 and not mc_head_done[0] and prev_pos < 8192:
                                                if prev_pos == len(mc_head_buf):
                                                    mc_head_buf.extend(written[: max(0, 8192 - len(mc_head_buf))])
                                                    if len(mc_head_buf) >= 64:
                                                        res_enc = self._check_incoming_archive_bytes(
                                                            download_id, bytes(mc_head_buf), total_bytes=total_bytes
                                                        )
                                                        if res_enc is not None or len(mc_head_buf) >= 8192:
                                                            mc_head_done[0] = True
                                                else:
                                                    mc_head_done[0] = True

                                        with chunk_lock:
                                            _cached_bver = coord.bisect_version
                                            _cached_end = end = c["end"]

                                        def _flush_mc() -> bool:
                                            nonlocal pos, end, last_flush, _cached_end
                                            had_bytes = bool(wbuf)
                                            pos, end, finished = coord.flush_coalesced_buffer(
                                                fd,
                                                chunk_idx,
                                                pos,
                                                wbuf,
                                                io_fallback_lock=io_fallback_lock,
                                                meter=meter,
                                                on_written=_on_mc_head_written if (chunk_idx == 0 and not mc_head_done[0]) else None,
                                            )
                                            _cached_end = end
                                            if had_bytes:
                                                last_flush = time.monotonic()
                                                if (
                                                    chunk_idx == 0
                                                    and pos >= min(8192, total_bytes)
                                                    and mc_tail_ready[0]
                                                    and not mc_tail_done[0]
                                                ):
                                                    _maybe_check_mc_tail()
                                            return finished

                                        def _rem_budget_mc() -> int:
                                            nonlocal _cached_bver, _cached_end
                                            cur_bv = coord.bisect_version
                                            if cur_bv != _cached_bver:
                                                with chunk_lock:
                                                    _cached_end = c["end"]
                                                    _cached_bver = coord.bisect_version
                                            return max(0, (_cached_end - (pos + len(wbuf) - skip_bytes)) + 1)

                                        try:
                                            for data in self._iter_http_stream(
                                                resp,
                                                chunk_stop,
                                                initial_offset=max(0, pos - c["start"]),
                                                remaining_fn=_rem_budget_mc,
                                            ):
                                                if not data:
                                                    continue
                                                if chunk_stop():
                                                    _flush_mc()
                                                    return
                                                if skip_bytes > 0:
                                                    if len(data) <= skip_bytes:
                                                        skip_bytes -= len(data)
                                                        continue
                                                    data = data[skip_bytes:]
                                                    skip_bytes = 0

                                                if coord.bisect_version != _cached_bver:
                                                    with chunk_lock:
                                                        _cached_end = c["end"]
                                                        _cached_bver = coord.bisect_version
                                                end = _cached_end
                                                remaining = (end - (pos + len(wbuf))) + 1
                                                if remaining <= 0:
                                                    _flush_mc()
                                                    break
                                                if len(data) > remaining:
                                                    data = data[:remaining]
                                                if not data:
                                                    _flush_mc()
                                                    break

                                                self._limiter.consume(len(data), chunk_stop)
                                                if chunk_stop():
                                                    _flush_mc()
                                                    return

                                                wbuf.extend(data)
                                                flush_thresh = self._limiter.effective_flush_bytes(
                                                    max(0, pos - c["start"]) + len(wbuf)
                                                )
                                                if (
                                                    len(wbuf) >= flush_thresh
                                                    or (time.monotonic() - last_flush) >= 0.1
                                                    or (pos + len(wbuf)) > end
                                                ):
                                                    # Only break early if chunk was bisected (end < req_end); when end == req_end,
                                                    # let the loop advance 1 step to StopIteration so h11 consumes EndOfMessage
                                                    # and returns the warm keep-alive socket to the pool!
                                                    if _flush_mc() and end < req_end:
                                                        break
                                            _flush_mc()
                                        finally:
                                            if wbuf:
                                                _flush_mc()
                                    with chunk_lock:
                                        end = c["end"]
                                    if pos <= end and not chunk_stop():
                                        raise RuntimeError(
                                            f"Incomplete chunk {chunk_idx} ({pos - c['start']} / {end - c['start'] + 1} bytes)"
                                        )
                                    if end == total_bytes - 1 and pos > end and not mc_tail_done[0]:
                                        mc_tail_ready[0] = True
                                        _maybe_check_mc_tail()
                                    break
                                except (
                                    _QuotaCooldownError,
                                    _HtmlResponseError,
                                    _PermanentHttpError,
                                    _InsufficientDiskSpaceError,
                                    httpx.ProxyError,
                                ):
                                    abort_ev.set()
                                    with chunk_lock:
                                        work_cond.notify_all()
                                    raise
                                except httpx.TransportError as c_exc:
                                    with chunk_lock:
                                        has_any_healthy = bool(ever_healthy)
                                        was_self_ok_c = worker_id in ever_healthy
                                    if (
                                        isinstance(c_exc, (httpx.ConnectError, httpx.ConnectTimeout))
                                        and (proxy_url or local_address)
                                        and not has_any_healthy
                                    ):
                                        abort_ev.set()
                                        with chunk_lock:
                                            work_cond.notify_all()
                                        raise c_exc
                                    if has_any_healthy and not marked_healthy and not chunk_stop():
                                        if was_self_ok_c and steal_retry < 1:
                                            steal_retry += 1
                                            self._sleep_interruptible(0.08, chunk_stop)
                                            continue
                                        if not was_self_ok_c and cold_retry < 1:
                                            cold_retry += 1
                                            self._sleep_interruptible(0.12, chunk_stop)
                                            continue
                                        if _yield_chunk_to_survivors():
                                            yielded_chunk = True
                                            return
                                    attempt += 1
                                    if chunk_stop():
                                        return
                                    if attempt > MAX_CHUNK_RETRIES:
                                        if _yield_chunk_to_survivors():
                                            yielded_chunk = True
                                            return
                                        abort_ev.set()
                                        with chunk_lock:
                                            work_cond.notify_all()
                                        raise c_exc
                                    self._sleep_interruptible(float(attempt), chunk_stop)
                                except Exception as exc:
                                    if _is_disk_full_error(exc):
                                        abort_ev.set()
                                        with chunk_lock:
                                            work_cond.notify_all()
                                        raise _InsufficientDiskSpaceError(
                                            "Disk became full while writing download — free up space and retry."
                                        ) from exc
                                    attempt += 1
                                    if chunk_stop():
                                        return
                                    if attempt > MAX_CHUNK_RETRIES:
                                        if _yield_chunk_to_survivors():
                                            yielded_chunk = True
                                            return
                                        abort_ev.set()
                                        with chunk_lock:
                                            work_cond.notify_all()
                                        raise exc
                                    self._sleep_interruptible(float(attempt), chunk_stop)
                                finally:
                                    if marked_healthy:
                                        with chunk_lock:
                                            healthy_workers.discard(worker_id)

                            if yielded_chunk or chunk_stop():
                                return
                            with chunk_lock:
                                wait_peers_mc = worker_id in ever_healthy
                            chunk_idx, bisect_snap_mc, bisect_done_mc = coord.claim_next_chunk(
                                worker_id,
                                should_stop=chunk_stop,
                                can_bisect=lambda: (
                                    not bisect_rejected[0]
                                    and not downshift_ev.is_set()
                                    and not abort_ev.is_set()
                                    and (not hit_concurrency_cap[0] or len(alive_workers) <= peak_healthy[0])
                                ),
                                can_wait_for_peers=wait_peers_mc,
                                bisect_fn=_try_bisect_straggler,
                            )
                            if bisect_snap_mc is not None:
                                self._persist_bisected_chunks(
                                    download_id,
                                    total_bytes,
                                    bisect_snap_mc,
                                    bisect_done_mc,
                                    last_persist,
                                    lambda: monitor_stop.is_set() or chunk_stop(),
                                )
                finally:
                    coord.release_worker(worker_id)

            last_recorded = [initial_done]

            def monitor_progress() -> None:
                while not (monitor_stop.is_set() or should_stop() or downshift_ev.is_set()):
                    now = time.monotonic()
                    with chunk_lock:
                        bps = meter.sample(now)
                        total_done = sum(c["current"] - c["start"] for c in chunks)
                        snapshot_chunks = [dict(c) for c in chunks]
                    delta_q = total_done - last_recorded[0]
                    if host_key and delta_q > 0 and (delta_q >= QUOTA_FLUSH_BYTES or (now - last_quota_flush[0]) >= 5.0):
                        self.quotas.record_transfer(host_key, delta_q)
                        last_recorded[0] = total_done
                        last_quota_flush[0] = now
                    remaining = max(0, total_bytes - total_done)
                    eta = int(remaining / bps) if bps > 1 else 0
                    persist_mc: tuple[int, int, float, int, list[dict[str, int]]] | None = None
                    with self._lock:
                        self._last_progress_ts[download_id] = now
                        it = self._items.get(download_id)
                        if it and it.status == "downloading" and not (monitor_stop.is_set() or should_stop() or downshift_ev.is_set()):
                            it.downloaded_bytes = total_done
                            it.speed_bps = bps
                            it.eta_seconds = eta
                            it.chunks = snapshot_chunks
                            if now - last_persist[0] >= 1.5:
                                last_persist[0] = now
                                persist_mc = (it.total_bytes, total_done, bps, eta, snapshot_chunks)
                    if persist_mc is not None:
                        self.db.update_download_progress(
                            download_id,
                            total_bytes=persist_mc[0],
                            downloaded_bytes=persist_mc[1],
                            speed_bps=persist_mc[2],
                            eta_seconds=persist_mc[3],
                            chunks=persist_mc[4],
                        )
                    self._emit_update()
                    if total_done >= total_bytes:
                        break
                    time.sleep(0.2)

            monitor = threading.Thread(target=monitor_progress, daemon=True)
            monitor.start()

            try:
                if initial_workers:
                    with ThreadPoolExecutor(max_workers=len(initial_workers)) as pool:
                        futures = [pool.submit(download_chunk, i) for i in initial_workers]
                        for f in futures:
                            try:
                                f.result()
                            except Exception as exc:
                                worker_errors.append(exc)
                                abort_ev.set()
            finally:
                monitor_stop.set()
                monitor.join(timeout=1.5)

            final_done = sum(c["current"] - c["start"] for c in chunks)
            if host_key and final_done > last_recorded[0]:
                self.quotas.record_transfer(host_key, final_done - last_recorded[0])
            with self._lock:
                it = self._items.get(download_id)
                if it:
                    it.chunks = [dict(c) for c in chunks]
                    it.downloaded_bytes = final_done
                    self.db.upsert_download(it)

            # Prioritize quota, disk-full, permanent, HTML, and proxy errors over downshift
            for werr in worker_errors:
                if isinstance(
                    werr,
                    (
                        _QuotaCooldownError,
                        _InsufficientDiskSpaceError,
                        _PermanentHttpError,
                        _HtmlResponseError,
                        httpx.ProxyError,
                    ),
                ) and not cancel_ev.is_set():
                    raise werr
            if downshift_ev.is_set() and not cancel_ev.is_set() and not pause_ev.is_set() and not self._stop_manager.is_set():
                ds = _DownshiftToSingleStream()
                ds.status_code = int(downshift_meta.get("status_code") or 0)  # type: ignore[attr-defined]
                ds.preserve_range = bool(downshift_meta.get("preserve_range", True))  # type: ignore[attr-defined]
                ds.if_range_mismatch = bool(downshift_meta.get("if_range_mismatch", False))  # type: ignore[attr-defined]
                ds.new_total_bytes = int(downshift_meta.get("new_total_bytes") or 0)  # type: ignore[attr-defined]
                ds.new_etag = str(downshift_meta.get("new_etag") or "")  # type: ignore[attr-defined]
                ds.new_last_modified = str(downshift_meta.get("new_last_modified") or "")  # type: ignore[attr-defined]
                raise ds

            if worker_errors and not cancel_ev.is_set():
                raise worker_errors[0]
            if not should_stop() and final_done < total_bytes:
                raise RuntimeError(
                    f"Incomplete multi-chunk transfer ({final_done} / {total_bytes} bytes received)"
                )
            if not should_stop() and hit_concurrency_cap[0] and peak_healthy[0] >= 1:
                self._record_runtime_host_cap(
                    (host_key, (urlparse(url).hostname or "").lower()),
                    peak_healthy[0],
                )
            elif not should_stop() and final_done >= total_bytes:
                self._record_runtime_host_clean((host_key, (urlparse(url).hostname or "").lower()))
        finally:
            os.close(fd)

    def _run_stream_first_dynamic_http(
        self,
        download_id: str,
        orig_url: str,
        url: str,
        extra_headers: dict[str, str],
        save_dir: Path,
        part_path: Path,
        max_chunks: int,
        pause_ev: threading.Event,
        cancel_ev: threading.Event,
        should_stop: Callable[[], bool],
        *,
        host_key: str = "",
        cookies: Any = None,
        expect_file: bool = False,
        refresh_url_cb: Callable[[], tuple[str, dict[str, str]] | None] | None = None,
        prefer_cffi_first: bool = False,
        proxy_url: str | None = None,
        local_address: str | None = None,
    ) -> tuple[Any, ...] | None:
        """Stream-First dynamic multi-chunk engine:
        1. Opens Connection 0 with ONE virgin GET from byte 0 (zero HEAD / pre-flight probes,
           so single-use tokens can never be burned).
        2. While Connection 0 streams, probes Connection 1 on the tail range.
        3. If Connection 1 proves HTTP 206, dynamically partitions the remaining bytes across up to
           `max_chunks` workers with per-worker work-stealing and straggler tail-bisection.
        4. If Connection 1 is rejected (503/429/403/200/HTML), Connection 1 exits silently while
           Connection 0 completes the entire file uninterrupted and caches a 15-min cap of 1.
        """
        max_chunks = max(1, min(MAX_CHUNKS_PER_DOWNLOAD, int(max_chunks or 1)))
        _fs_mkdir(part_path.parent, parents=True, exist_ok=True)
        attempt = 0
        burst_429_retries = 0
        url_refreshed = False
        cd_applied = [False]
        fallback_host = host_key or (urlparse(url).hostname or "").lower() or "http"

        _, eff_cookies = merge_cookie_header_into_jar(
            self._http_headers(url, extra_headers), cookies, url
        )
        cffi_stream_mocked = hasattr(getattr(self, "_try_curl_cffi_stream", None), "_mock_name")
        http_client_mocked = _is_http_client_mocked()
        eff_sf_imp = _infer_cffi_impersonate((extra_headers or {}).get("User-Agent"))
        start_with_cffi = bool(
            has_curl_cffi()
            and not cffi_stream_mocked
            and not http_client_mocked
            and (
                self._should_use_cffi_tls(orig_url, url, host_key)
                or (prefer_cffi_first and not is_loopback_url(url))
            )
        )
        use_cffi_sf = start_with_cffi
        cffi_sf_tried = use_cffi_sf
        cffi_promoted_here = False

        def _open_sf_client(
            target_u: str,
            *,
            timeout: Any,
            limits: Any = None,
            cli_cookies: Any = None,
            force_cffi: bool | None = None,
        ) -> Any:
            want_cffi = use_cffi_sf if force_cffi is None else force_cffi
            if want_cffi:
                return make_cffi_http_client(
                    proxy_url=proxy_url,
                    local_address=local_address,
                    target_url=target_u,
                    follow_redirects=True,
                    timeout=timeout,
                    cookies=cli_cookies,
                    impersonate=eff_sf_imp,
                )
            kw_mc: dict[str, Any] = {
                "proxy_url": proxy_url,
                "local_address": local_address,
                "target_url": target_u,
                "follow_redirects": True,
                "timeout": timeout,
                "cookies": cli_cookies,
            }
            if limits is not None:
                kw_mc["limits"] = limits
            return make_http_client(**kw_mc)

        while True:
            switch_to_cffi_now = False
            sf_conn_timeout = 5.0 if self._has_preintercept_verdict(download_id) else 10.0
            with _open_sf_client(
                url,
                timeout=httpx.Timeout(30.0, connect=sf_conn_timeout),
                cli_cookies=eff_cookies,
            ) as client0:
                while True:
                    if cancel_ev.is_set():
                        raise _DownloadCancelled()
                    if pause_ev.is_set() or self._stop_manager.is_set():
                        raise _DownloadPaused()

                    req_headers = self._http_headers(url, extra_headers)
                    req_headers_no_ck, cur_cookies = merge_cookie_header_into_jar(req_headers, cookies, url)
                    if cur_cookies is not None and cur_cookies is not eff_cookies:
                        try:
                            client0.cookies.update(cur_cookies)
                        except Exception:
                            pass
                    try:
                        with client0.stream("GET", url, headers=req_headers_no_ck) as resp0:
                            apply_stream_tcp_nodelay(resp0, stop_check=should_stop)
                            if resp0.status_code == 509:
                                hdrs = dict(resp0.headers)
                                wait_s, exact_hdr = parse_retry_after_header(hdrs)
                                raise _QuotaCooldownError(
                                    wait_s,
                                    fallback_host,
                                    f"Host quota / rate limit reached (HTTP {resp0.status_code})",
                                    exact=exact_hdr,
                                )
                            if resp0.status_code == 429:
                                # During live pre-intercept verdict, fail fast on 429 (often slot contention behind
                                # Chromium's paused Response socket) instead of sleeping/setting a 300s quota cooldown!
                                if self._has_preintercept_verdict(download_id):
                                    raise _PermanentHttpError("HTTP 429 slot busy during pre-intercept")
                                hdrs = dict(resp0.headers)
                                wait_s, exact_hdr = parse_retry_after_header(hdrs)
                                if exact_hdr and wait_s < 60 and burst_429_retries < 2:
                                    burst_429_retries += 1
                                    self._sleep_interruptible(float(wait_s), should_stop)
                                    continue
                                if not exact_hdr and burst_429_retries < 1 and str(getattr(self.settings, "proxy_mode", "off")) == "off":
                                    burst_429_retries += 1
                                    self._sleep_interruptible(3.0, should_stop)
                                    continue
                                cd_wait = wait_s if exact_hdr else 300
                                raise _QuotaCooldownError(
                                    cd_wait,
                                    fallback_host,
                                    "Host rate limit reached (HTTP 429)",
                                    exact=exact_hdr,
                                )

                            def _run_cffi_403() -> tuple[bool, Path]:
                                quota_buf = [0]
                                try:
                                    return self._try_curl_cffi_stream(
                                        download_id,
                                        url,
                                        req_headers,
                                        part_path,
                                        0,
                                        should_stop,
                                        host_key,
                                        expect_file,
                                        quota_buf,
                                        cd_applied,
                                        cookies=cookies,
                                        proxy_url=proxy_url,
                                        local_address=local_address,
                                    )
                                finally:
                                    if quota_buf[0] > 0 and host_key:
                                        self.quotas.record_transfer(host_key, quota_buf[0])

                            # Promote to Chrome-TLS multi-chunk Stream-First on 403/503 (e.g. Cloudflare / fileq)
                            if (
                                resp0.status_code in (403, 503)
                                and prefer_cffi_first
                                and not use_cffi_sf
                                and not cffi_sf_tried
                                and has_curl_cffi()
                                and not cffi_stream_mocked
                            ):
                                cffi_sf_tried = True
                                use_cffi_sf = True
                                cffi_promoted_here = True
                                switch_to_cffi_now = True
                                break
                            if resp0.status_code == 403 and prefer_cffi_first and not use_cffi_sf:
                                try:
                                    cffi_ok, part_path = _run_cffi_403()
                                except RuntimeError:
                                    with self._lock:
                                        part_path = self._active_part_paths.get(download_id) or part_path
                                    _sf_part_long = _win_long_fs_path(part_path)
                                    if os.path.exists(_sf_part_long) and os.stat(_sf_part_long).st_size > 0:
                                        return ("single_stream", url, extra_headers, part_path, True)
                                    raise
                                if cffi_ok:
                                    return None
                            if (
                                resp0.status_code in (403, 410)
                                and not url_refreshed
                                and refresh_url_cb is not None
                                and not self._has_preintercept_verdict(download_id)
                            ):
                                refreshed_pair = refresh_url_cb()
                                if refreshed_pair:
                                    url, extra_headers = refreshed_pair
                                    url_refreshed = True
                                    continue
                            if (
                                resp0.status_code in (403, 503)
                                and not prefer_cffi_first
                                and not use_cffi_sf
                                and not cffi_sf_tried
                                and has_curl_cffi()
                                and not cffi_stream_mocked
                            ):
                                cffi_sf_tried = True
                                use_cffi_sf = True
                                cffi_promoted_here = True
                                switch_to_cffi_now = True
                                break
                            if resp0.status_code == 403 and not prefer_cffi_first and not use_cffi_sf:
                                try:
                                    cffi_ok, part_path = _run_cffi_403()
                                except RuntimeError:
                                    with self._lock:
                                        part_path = self._active_part_paths.get(download_id) or part_path
                                    _sf_part_long = _win_long_fs_path(part_path)
                                    if os.path.exists(_sf_part_long) and os.stat(_sf_part_long).st_size > 0:
                                        return ("single_stream", url, extra_headers, part_path, True)
                                    raise
                                if cffi_ok:
                                    return None
                            if resp0.status_code == 407 and proxy_url:
                                raise httpx.ProxyError("HTTP 407 Proxy Authentication Required")
                            if resp0.status_code in (400, 401, 403, 404, 410, 451):
                                raise _PermanentHttpError(f"HTTP {resp0.status_code} while downloading")
                            if resp0.status_code >= 400:
                                if resp0.status_code == 503 and self._has_preintercept_verdict(download_id):
                                    # Fail fast on 503 during pre-intercept verdict (avoid 9s retry > 8s timeout)
                                    raise _PermanentHttpError("HTTP 503 slot busy during pre-intercept")
                                raise RuntimeError(f"HTTP {resp0.status_code} while downloading")

                            raw_cdisp = resp0.headers.get("content-disposition") or ""
                            if expect_file:
                                ctype = (resp0.headers.get("content-type") or "").lower()
                                if "text/html" in ctype and "attachment" not in raw_cdisp.lower():
                                    # Many Cloudflare/WAF CDN nodes serve 200 text/html challenges to Python TLS:
                                    # promote cleanly to Chrome-TLS multi-chunk before failing pre-intercept!
                                    if (
                                        not use_cffi_sf
                                        and not cffi_sf_tried
                                        and has_curl_cffi()
                                        and not cffi_stream_mocked
                                    ):
                                        cffi_sf_tried = True
                                        use_cffi_sf = True
                                        cffi_promoted_here = True
                                        switch_to_cffi_now = True
                                        break
                                    snippet_txt = ""
                                    try:
                                        raw_snip = bytearray()
                                        for _ch_h in resp0.iter_bytes():
                                            if _ch_h:
                                                raw_snip.extend(_ch_h[: max(0, 1024 - len(raw_snip))])
                                                if len(raw_snip) >= 1024:
                                                    break
                                        if raw_snip:
                                            _txt = re.sub(r"<[^>]+>", " ", raw_snip.decode("utf-8", errors="ignore"))
                                            _txt = re.sub(r"\s+", " ", _txt).strip()
                                            if _txt:
                                                snippet_txt = f" [{_txt[:120]}]"
                                    except Exception:
                                        pass
                                    raise _HtmlResponseError(
                                        f"Host returned a webpage instead of the file (login, quota, or verification gate) — click 'Verify in App' to download.{snippet_txt}"
                                    )

                            self._signal_preintercept_verdict(download_id, True, "ok")
                            stream_url = str(resp0.url) or url
                            if use_cffi_sf and cffi_promoted_here:
                                self.mark_cffi_tls_host(orig_url, url, stream_url, host_key)
                            raw_clen = (resp0.headers.get("content-length") or "").strip()
                            total_bytes = int(raw_clen) if raw_clen.isdigit() else 0
                            if total_bytes == 0 and resp0.status_code == 206:
                                cr0 = resp0.headers.get("content-range") or ""
                                if "/" in cr0:
                                    tot_part = cr0.rsplit("/", 1)[-1].strip()
                                    if tot_part.isdigit():
                                        total_bytes = int(tot_part)

                            ar_low = (resp0.headers.get("accept-ranges") or "").lower()
                            resp_etag = (resp0.headers.get("etag") or "").strip()
                            resp_lm = (resp0.headers.get("last-modified") or "").strip()
                            cd_name = parse_content_disposition(raw_cdisp)

                            with self._lock:
                                it_meta = self._items.get(download_id)
                                if it_meta:
                                    it_meta.resolved_url = stream_url
                                    if total_bytes > 0:
                                        it_meta.total_bytes = total_bytes
                                    if "bytes" in ar_low or resp0.status_code == 206:
                                        it_meta.supports_range = True
                                    if resp_etag and not resp_etag.startswith("W/"):
                                        it_meta.etag = resp_etag
                                    if resp_lm:
                                        it_meta.last_modified = resp_lm
                                    if cd_name and not cd_applied[0]:
                                        reserved = self._reserved_filenames(save_dir, download_id)
                                        unique = _unique_target_path(save_dir, cd_name, reserved=reserved)
                                        it_meta.filename = unique.name
                                        it_meta.category = infer_category(unique.name)
                                        part_path = Path(f"{unique}.aetherpart")
                                        self._active_part_paths[download_id] = part_path
                                        cd_applied[0] = True
                                    self.db.upsert_download(it_meta)

                            if total_bytes > 0:
                                _ensure_disk_space(save_dir, total_bytes)

                            prem_mc = bool(getattr(self.settings, "premium_multi_chunk", False))
                            is_strict_host = not prem_mc and (
                                (host_key or "").lower() in SINGLE_CONNECTION_HOSTS
                                or any(
                                    _host_matches_token((urlparse(u).hostname or "").lower(), tok)
                                    for u in (orig_url, stream_url)
                                    for tok in SINGLE_CONNECTION_HOSTS
                                )
                            )
                            ar_allows_probe = ("bytes" in ar_low) if is_strict_host else ("none" not in ar_low)
                            can_probe = (
                                max_chunks > 1
                                and total_bytes >= CHUNK_THRESHOLD_BYTES
                                and resp0.status_code == 200
                                and ar_allows_probe
                            )

                            fd = os.open(os.fspath(_win_long_fs_path(part_path)), os.O_CREAT | os.O_RDWR | os.O_TRUNC | _get_o_binary(), 0o644)
                            fd_closed = [False]
                            state_lock = threading.Lock()
                            io_fallback_lock = threading.Lock()
                            meter = SpeedMeter()
                            chunks: list[dict[str, int]] = [
                                {"id": 0, "start": 0, "end": (total_bytes - 1) if total_bytes > 0 else (1 << 62), "current": 0}
                            ]
                            multi_active = [False]
                            probe_rejected = [False]
                            probe_using_fd = [False]
                            conn0_done = threading.Event()
                            probe_settled_ev = threading.Event()
                            abort_ev = threading.Event()
                            monitor_stop = threading.Event()
                            worker_errors: list[Exception] = []
                            spawned_threads: list[threading.Thread] = []
                            coord_sf = ChunkPoolCoordinator(chunks, lock=state_lock, initial_workers=[0])
                            pending_queue = coord_sf.pending_queue
                            alive_stealers = coord_sf.alive_workers
                            claimed_chunks = coord_sf.claimed_chunks
                            work_cond = coord_sf.cond
                            in_flight_end = coord_sf.in_flight_end
                            healthy_workers: set[int] = {0}
                            peak_healthy = [1]
                            hit_concurrency_cap = [False]
                            bisect_rejected_sf = [False]
                            head_buf = bytearray()
                            head_checked = [False]
                            tail_ready = [False]
                            tail_checked = [False]
                            last_recorded = [0]
                            last_persist = [time.monotonic()]
                            last_quota_flush = [time.monotonic()]
                            stream_dom = (urlparse(stream_url).hostname or "").lower()
                            orig_dom = (urlparse(orig_url).hostname or "").lower()
                            cap_keys = (host_key, stream_dom) if stream_dom else (host_key, orig_dom)
                            probe_client_ref: list[Any] = [None]
                            # Strip origin Cookie/Authorization on cross-origin redirect and preserve Set-Cookie from client0
                            cross_origin_redir = _url_origin_tuple(stream_url) != _url_origin_tuple(url)
                            stream_extra_headers = (
                                {
                                    k: v
                                    for k, v in extra_headers.items()
                                    if k.lower() not in ("cookie", "authorization")
                                }
                                if cross_origin_redir
                                else dict(extra_headers)
                            )
                            seed_cookies = getattr(client0, "cookies", None) or cur_cookies
                            stream_hdrs_no_ck, stream_cookies = merge_cookie_header_into_jar(
                                self._http_headers(stream_url, stream_extra_headers), seed_cookies, stream_url
                            )
                            sf_pool_limits = httpx.Limits(
                                max_connections=max(8, max_chunks * 2),
                                max_keepalive_connections=max(4, max_chunks),
                                keepalive_expiry=30.0,
                            )

                            def worker_stop() -> bool:
                                return should_stop() or abort_ev.is_set()

                            apply_stream_tcp_nodelay(
                                resp0,
                                stop_check=worker_stop,
                                stall_timeout_fn=lambda: 10.0 if len(healthy_workers) > 1 else 30.0,
                            )

                            def _check_tail_archive() -> None:
                                if tail_checked[0] or total_bytes <= 0:
                                    return
                                with state_lock:
                                    if tail_checked[0] or not tail_ready[0] or chunks[0]["current"] < min(8192, total_bytes):
                                        return
                                    tail_checked[0] = True
                                try:
                                    head_sample = _pread_bytes(fd, min(8192, total_bytes), 0, fallback_lock=io_fallback_lock)
                                    tail_len = min(65536, total_bytes)
                                    tail_sample = _pread_bytes(
                                        fd, tail_len, max(0, total_bytes - tail_len), fallback_lock=io_fallback_lock
                                    )
                                    self._check_incoming_archive_bytes(
                                        download_id, head_sample, tail_bytes=tail_sample, total_bytes=total_bytes
                                    )
                                except OSError:
                                    pass

                            def _steal_range_worker(
                                worker_id: int,
                                initial_chunk_idx: int | None,
                                initially_healthy: bool = False,
                                reuse_client: httpx.Client | None = None,
                            ) -> None:
                                c_idx = initial_chunk_idx
                                was_self_ok = initially_healthy or (worker_id == 0)
                                cli_w: httpx.Client | None = reuse_client
                                owns_cli_w = reuse_client is None

                                def _acquire_next_chunk_sf() -> int | None:
                                    next_idx, bisect_snap_w, bisect_done_w = coord_sf.claim_next_chunk(
                                        worker_id,
                                        should_stop=worker_stop,
                                        can_bisect=lambda: (
                                            not bisect_rejected_sf[0]
                                            and not probe_rejected[0]
                                            and (not hit_concurrency_cap[0] or len(alive_stealers) <= peak_healthy[0])
                                        ),
                                        can_wait_for_peers=was_self_ok,
                                        bisect_fn=_try_bisect_straggler,
                                    )
                                    if bisect_snap_w is not None:
                                        self._persist_bisected_chunks(
                                            download_id,
                                            total_bytes,
                                            bisect_snap_w,
                                            bisect_done_w,
                                            last_persist,
                                            lambda: monitor_stop.is_set() or worker_stop(),
                                        )
                                    return next_idx

                                def _yield_chunk_sf(active_idx: int) -> bool:
                                    nonlocal cli_w, owns_cli_w
                                    with state_lock:
                                        if not coord_sf.yield_chunk_to_peer_locked(worker_id, active_idx):
                                            return False
                                        hit_concurrency_cap[0] = True
                                        if active_idx >= max_chunks:
                                            bisect_rejected_sf[0] = True
                                    if cli_w is not None:
                                        try:
                                            cli_w.close()
                                        except Exception:
                                            pass
                                        cli_w = None
                                        owns_cli_w = False
                                    coord_sf.notify_all()
                                    return True

                                try:
                                    if c_idx is None:
                                        c_idx = _acquire_next_chunk_sf()
                                    while c_idx is not None and not worker_stop():
                                        with state_lock:
                                            c = chunks[c_idx]
                                            claimed_chunks[worker_id] = c_idx
                                        attempt_w = 0
                                        steal_retry_w = 0
                                        sole_retry_w = 0
                                        yielded = False
                                        while True:
                                            with state_lock:
                                                pos = c["current"]
                                                end = c["end"]
                                            if pos > end or worker_stop():
                                                break
                                            req_end_w = end
                                            hdrs_w = dict(stream_hdrs_no_ck)
                                            hdrs_w["Range"] = f"bytes={pos}-{req_end_w}"
                                            marked = False
                                            try:
                                                if cli_w is None:
                                                    cli_w = _open_sf_client(
                                                        stream_url,
                                                        timeout=httpx.Timeout(30.0, connect=10.0),
                                                        limits=sf_pool_limits,
                                                        cli_cookies=stream_cookies,
                                                    )
                                                    owns_cli_w = True
                                                with cli_w.stream("GET", stream_url, headers=hdrs_w) as r_w:
                                                    apply_stream_tcp_nodelay(
                                                        r_w,
                                                        stop_check=worker_stop,
                                                        stall_timeout_fn=lambda: 10.0 if len(healthy_workers) > 1 else 30.0,
                                                    )
                                                    if r_w.status_code == 509 or (
                                                        r_w.status_code == 429
                                                        and (r_w.headers.get("retry-after") or r_w.headers.get("x-mega-time-left"))
                                                    ):
                                                        wait_s, exact_hdr = parse_retry_after_header(dict(r_w.headers))
                                                        if r_w.status_code == 429 and exact_hdr and wait_s < 60:
                                                            if _yield_chunk_sf(c_idx):
                                                                yielded = True
                                                                return
                                                            if attempt_w < 2:
                                                                attempt_w += 1
                                                                self._sleep_interruptible(float(wait_s), worker_stop)
                                                                continue
                                                        raise _QuotaCooldownError(
                                                            wait_s,
                                                            fallback_host,
                                                            f"Host quota / rate limit reached (HTTP {r_w.status_code})",
                                                            exact=exact_hdr,
                                                        )
                                                    if r_w.status_code == 407 and proxy_url:
                                                        raise httpx.ProxyError("Proxy authentication required (HTTP 407)")
                                                    if r_w.status_code in (503, 429, 403, 502):
                                                        with state_lock:
                                                            sole_survivor_sf = len(alive_stealers - {worker_id}) == 0
                                                        max_sr_w = 2 if sole_survivor_sf else 1
                                                        if (was_self_ok or sole_survivor_sf) and steal_retry_w < max_sr_w and not worker_stop():
                                                            steal_retry_w += 1
                                                            self._sleep_interruptible(0.08 * steal_retry_w, worker_stop)
                                                            continue
                                                        if _yield_chunk_sf(c_idx):
                                                            yielded = True
                                                            return
                                                        with state_lock:
                                                            now_sole_sf = len(alive_stealers - {worker_id}) == 0
                                                        if now_sole_sf and sole_retry_w < 2 and not worker_stop():
                                                            sole_retry_w += 1
                                                            self._sleep_interruptible(0.10 * sole_retry_w, worker_stop)
                                                            continue
                                                        raise RuntimeError(f"HTTP {r_w.status_code} on dynamic chunk {c_idx}")
                                                    if r_w.status_code == 410 and refresh_url_cb is not None:
                                                        raise RuntimeError(f"HTTP 410 on dynamic chunk {c_idx}")
                                                    if r_w.status_code in (400, 401, 404, 410, 451):
                                                        raise _PermanentHttpError(f"HTTP {r_w.status_code} on dynamic chunk {c_idx}")
                                                    if r_w.status_code != 206:
                                                        raise RuntimeError(f"HTTP {r_w.status_code} on dynamic chunk {c_idx}")
                                                    cr_w = r_w.headers.get("content-range") or ""
                                                    m_cr = re.match(r"bytes\s+(\d+)-[^/]*(?:/(\d+|\*))?", cr_w, re.IGNORECASE)
                                                    if m_cr is None:
                                                        raise RuntimeError(
                                                            f"Missing or malformed Content-Range on HTTP 206 for chunk {c_idx}"
                                                        )
                                                    if int(m_cr.group(1)) != pos:
                                                        raise RuntimeError(f"Content-Range mismatch on chunk {c_idx}")
                                                    cr_w_tot = int(m_cr.group(2)) if (m_cr.group(2) and m_cr.group(2).isdigit()) else 0
                                                    if cr_w_tot > 0 and total_bytes > 0 and cr_w_tot != total_bytes:
                                                        raise RuntimeError(
                                                            f"Content-Range total mismatch on chunk {c_idx} ({cr_w_tot} != {total_bytes})"
                                                        )
                                                    if expect_file:
                                                        ct_w = (r_w.headers.get("content-type") or "").lower()
                                                        cd_w = (r_w.headers.get("content-disposition") or "").lower()
                                                        if "text/html" in ct_w and "attachment" not in cd_w:
                                                            raise _HtmlResponseError(
                                                                "Host returned a webpage instead of the file — click 'Verify in App' to download."
                                                            )
                                                    was_self_ok = True
                                                    with state_lock:
                                                        healthy_workers.add(worker_id)
                                                        peak_healthy[0] = max(peak_healthy[0], len(healthy_workers))
                                                    marked = True
                                                    wbuf_w = bytearray()
                                                    last_flush_w = time.monotonic()
                                                    _cached_bver_w = coord_sf.bisect_version
                                                    _cached_end_w = end

                                                    def _flush_w() -> bool:
                                                        nonlocal pos, end, last_flush_w, _cached_end_w
                                                        had_w = bool(wbuf_w)
                                                        pos, end, fin_w = coord_sf.flush_coalesced_buffer(
                                                            fd,
                                                            c_idx,
                                                            pos,
                                                            wbuf_w,
                                                            io_fallback_lock=io_fallback_lock,
                                                            meter=meter,
                                                        )
                                                        _cached_end_w = end
                                                        if had_w:
                                                            last_flush_w = time.monotonic()
                                                        return fin_w

                                                    def _rem_budget_w() -> int:
                                                        nonlocal _cached_bver_w, _cached_end_w
                                                        cur_bv = coord_sf.bisect_version
                                                        if cur_bv != _cached_bver_w:
                                                            with state_lock:
                                                                _cached_end_w = c["end"]
                                                                _cached_bver_w = coord_sf.bisect_version
                                                        return max(0, (_cached_end_w - (pos + len(wbuf_w))) + 1)

                                                    try:
                                                        for data_w in self._iter_http_stream(
                                                            r_w,
                                                            worker_stop,
                                                            initial_offset=max(0, pos - c["start"]),
                                                            remaining_fn=_rem_budget_w,
                                                        ):
                                                            if not data_w:
                                                                continue
                                                            if worker_stop():
                                                                _flush_w()
                                                                return
                                                            if coord_sf.bisect_version != _cached_bver_w:
                                                                with state_lock:
                                                                    _cached_end_w = c["end"]
                                                                    _cached_bver_w = coord_sf.bisect_version
                                                            end = _cached_end_w
                                                            rem_w = (end - (pos + len(wbuf_w))) + 1
                                                            if rem_w <= 0:
                                                                _flush_w()
                                                                break
                                                            if len(data_w) > rem_w:
                                                                data_w = data_w[:rem_w]
                                                            if not data_w:
                                                                _flush_w()
                                                                break
                                                            self._limiter.consume(len(data_w), worker_stop)
                                                            if worker_stop():
                                                                _flush_w()
                                                                return
                                                            wbuf_w.extend(data_w)
                                                            if (
                                                                len(wbuf_w) >= self._limiter.effective_flush_bytes(
                                                                    max(0, pos - c["start"]) + len(wbuf_w)
                                                                )
                                                                or (time.monotonic() - last_flush_w) >= 0.1
                                                                or (pos + len(wbuf_w)) > end
                                                            ):
                                                                if _flush_w() and end < req_end_w:
                                                                    break
                                                        _flush_w()
                                                    finally:
                                                        if wbuf_w:
                                                            _flush_w()
                                                with state_lock:
                                                    end = c["end"]
                                                if pos <= end and not worker_stop():
                                                    raise RuntimeError(
                                                        f"Incomplete dynamic chunk {c_idx} ({pos - c['start']} / {end - c['start'] + 1} bytes)"
                                                    )
                                                if end == total_bytes - 1 and pos > end:
                                                    tail_ready[0] = True
                                                    _check_tail_archive()
                                                break
                                            except (
                                                _QuotaCooldownError,
                                                _HtmlResponseError,
                                                _PermanentHttpError,
                                                _InsufficientDiskSpaceError,
                                                httpx.ProxyError,
                                            ) as fatal_w:
                                                with state_lock:
                                                    worker_errors.append(fatal_w)
                                                    abort_ev.set()
                                                    work_cond.notify_all()
                                                return
                                            except httpx.TransportError as c_exc_w:
                                                if not marked and not worker_stop():
                                                    if was_self_ok and steal_retry_w < 1:
                                                        steal_retry_w += 1
                                                        self._sleep_interruptible(0.08, worker_stop)
                                                        continue
                                                    if _yield_chunk_sf(c_idx):
                                                        yielded = True
                                                        return
                                                attempt_w += 1
                                                if worker_stop():
                                                    return
                                                if attempt_w > MAX_CHUNK_RETRIES:
                                                    if _yield_chunk_sf(c_idx):
                                                        yielded = True
                                                        return
                                                    with state_lock:
                                                        worker_errors.append(c_exc_w)
                                                        abort_ev.set()
                                                        work_cond.notify_all()
                                                    return
                                                self._sleep_interruptible(float(attempt_w), worker_stop)
                                            except Exception as exc_w:
                                                if _is_disk_full_error(exc_w):
                                                    with state_lock:
                                                        worker_errors.append(
                                                            _InsufficientDiskSpaceError(
                                                                "Disk became full while writing download — free up space and retry."
                                                            )
                                                        )
                                                        abort_ev.set()
                                                        work_cond.notify_all()
                                                    return
                                                attempt_w += 1
                                                if worker_stop():
                                                    return
                                                if attempt_w > MAX_CHUNK_RETRIES:
                                                    if _yield_chunk_sf(c_idx):
                                                        yielded = True
                                                        return
                                                    with state_lock:
                                                        worker_errors.append(exc_w)
                                                        abort_ev.set()
                                                        work_cond.notify_all()
                                                    return
                                                self._sleep_interruptible(float(attempt_w), worker_stop)
                                            finally:
                                                if marked:
                                                    with state_lock:
                                                        healthy_workers.discard(worker_id)

                                        if yielded or worker_stop():
                                            return
                                        c_idx = _acquire_next_chunk_sf()
                                finally:
                                    if cli_w is not None and owns_cli_w:
                                        try:
                                            cli_w.close()
                                        except Exception:
                                            pass
                                    coord_sf.release_worker(worker_id)

                            def _probe_and_scale() -> None:
                                probe_len = max(65536, total_bytes // max_chunks)
                                last_start = (
                                    total_bytes // 2
                                    if max_chunks == 2
                                    else max(total_bytes // 2, total_bytes - probe_len)
                                )
                                hdrs_p = dict(stream_hdrs_no_ck)
                                hdrs_p["Range"] = f"bytes={last_start}-{total_bytes - 1}"
                                assigned_tail_id: int | None = None
                                reused_warm_cli = False
                                proven_206 = False
                                try:
                                    with _open_sf_client(
                                        stream_url,
                                        timeout=httpx.Timeout(12.0, connect=5.0),
                                        limits=sf_pool_limits,
                                        cli_cookies=stream_cookies,
                                    ) as cli_p:
                                        probe_client_ref[0] = cli_p
                                        with cli_p.stream("GET", stream_url, headers=hdrs_p) as r_p:
                                            apply_stream_tcp_nodelay(
                                                r_p,
                                                stop_check=lambda: should_stop() or abort_ev.is_set() or (not multi_active[0] and conn0_done.is_set()),
                                                stall_timeout_fn=lambda: 8.0 if not multi_active[0] else (10.0 if len(healthy_workers) > 1 else 30.0),
                                            )
                                            valid_206 = False
                                            if r_p.status_code == 206:
                                                cr_p = r_p.headers.get("content-range") or ""
                                                m_p = re.match(r"bytes\s+(\d+)-(\d+)/(\d+|\*)", cr_p, re.IGNORECASE)
                                                ct_p = (r_p.headers.get("content-type") or "").lower()
                                                cd_p = (r_p.headers.get("content-disposition") or "").lower()
                                                is_html_p = expect_file and "text/html" in ct_p and "attachment" not in cd_p
                                                if m_p and not is_html_p:
                                                    cr_start = int(m_p.group(1))
                                                    cr_tot = m_p.group(3)
                                                    tot_ok = (cr_tot == "*") or (int(cr_tot) == total_bytes)
                                                    if cr_start == last_start and tot_ok:
                                                        valid_206 = True

                                            if not valid_206:
                                                probe_rejected[0] = True
                                                self._record_runtime_host_cap(cap_keys, 1)
                                                probe_settled_ev.set()
                                                return
                                            proven_206 = True

                                            # 206 proven! Persist tentative chunks (using strictly flushed written_pos0) BEFORE preallocating
                                            # OUTSIDE state_lock so FAT32/exFAT/FUSE zero-fill never stalls Connection 0 or risks zero holes.
                                            with state_lock:
                                                written_pos0 = chunks[0]["current"]
                                                pre_pos0 = max(written_pos0, in_flight_end.get(0, 0))
                                                if conn0_done.is_set() or fd_closed[0] or worker_stop() or pre_pos0 >= last_start - 65536:
                                                    probe_settled_ev.set()
                                                    return
                                                probe_using_fd[0] = True
                                                pre_chunks = [
                                                    {"id": 0, "start": 0, "end": last_start - 1, "current": written_pos0},
                                                    {"id": 1, "start": last_start, "end": total_bytes - 1, "current": last_start},
                                                ]
                                            try:
                                                with self._lock:
                                                    it_pre = self._items.get(download_id)
                                                    if it_pre:
                                                        it_pre.supports_range = True
                                                        it_pre.chunks = pre_chunks
                                                        self.db.upsert_download(it_pre)
                                                _fast_preallocate(fd, total_bytes, io_lock=io_fallback_lock)
                                            finally:
                                                with state_lock:
                                                    probe_using_fd[0] = False

                                            # Atomically re-verify runway and partition [pos0, last_start - 1] + last_chunk
                                            middle_ids: list[int] = []
                                            with state_lock:
                                                pos0_now = max(chunks[0]["current"], in_flight_end.get(0, 0))
                                                if conn0_done.is_set() or worker_stop() or pos0_now >= last_start - 65536:
                                                    probe_settled_ev.set()
                                                    return
                                                rem_front = last_start - pos0_now
                                                min_front = 131072 if total_bytes < 4 * 1024 * 1024 else 512 * 1024
                                                n_front = max(1, min(max_chunks - 1, rem_front // min_front))
                                                step_f = rem_front // n_front
                                                split_0_end = (last_start - 1) if n_front == 1 else (pos0_now + step_f - 1)
                                                chunks[0]["end"] = split_0_end
                                                coord_sf.bisect_version += 1
                                                cursor = split_0_end + 1
                                                for m_idx in range(1, n_front):
                                                    m_end = (last_start - 1) if m_idx == n_front - 1 else (cursor + step_f - 1)
                                                    chunks.append({"id": m_idx, "start": cursor, "end": m_end, "current": cursor})
                                                    middle_ids.append(m_idx)
                                                    cursor = m_end + 1
                                                tail_id = len(chunks)
                                                assigned_tail_id = tail_id
                                                chunks.append(
                                                    {"id": tail_id, "start": last_start, "end": total_bytes - 1, "current": last_start}
                                                )
                                                multi_active[0] = True
                                                alive_stealers.add(tail_id)
                                                claimed_chunks[tail_id] = tail_id
                                                for m_id in middle_ids:
                                                    alive_stealers.add(m_id)
                                                    claimed_chunks[m_id] = m_id
                                                coord_sf.register_claimed_chunks_locked([tail_id, *middle_ids])
                                                healthy_workers.add(tail_id)
                                                peak_healthy[0] = max(peak_healthy[0], len(healthy_workers))

                                            probe_settled_ev.set()

                                            # Launch middle workers FIRST so sockets start connecting before SQLite upsert
                                            for m_idx in middle_ids:
                                                t_mid = threading.Thread(
                                                    target=_steal_range_worker,
                                                    args=(m_idx, m_idx),
                                                    daemon=True,
                                                )
                                                try:
                                                    t_mid.start()
                                                    with state_lock:
                                                        spawned_threads.append(t_mid)
                                                except Exception:
                                                    with state_lock:
                                                        claimed_chunks.pop(m_idx, None)
                                                        pending_queue.append(m_idx)
                                                        alive_stealers.discard(m_idx)
                                                        work_cond.notify_all()

                                            with state_lock:
                                                snap_now = [dict(ch) for ch in chunks]
                                            with self._lock:
                                                it_up = self._items.get(download_id)
                                                if it_up and it_up.status == "downloading" and not worker_stop():
                                                    it_up.supports_range = True
                                                    it_up.chunks = snap_now
                                                    self.db.upsert_download(it_up)
                                            self._emit_update(force=True)

                                            # Reuse this already-open 206 stream for the tail chunk
                                            tail_c = chunks[tail_id]
                                            pos_p = last_start
                                            end_p = total_bytes - 1
                                            req_end_p = total_bytes - 1
                                            wbuf_p = bytearray()
                                            last_flush_p = time.monotonic()
                                            _cached_bver_p = coord_sf.bisect_version
                                            _cached_end_p = end_p

                                            def _flush_p() -> bool:
                                                nonlocal pos_p, end_p, last_flush_p, _cached_end_p
                                                had_p = bool(wbuf_p)
                                                pos_p, end_p, fin_p = coord_sf.flush_coalesced_buffer(
                                                    fd,
                                                    tail_id,
                                                    pos_p,
                                                    wbuf_p,
                                                    io_fallback_lock=io_fallback_lock,
                                                    meter=meter,
                                                )
                                                _cached_end_p = end_p
                                                if had_p:
                                                    last_flush_p = time.monotonic()
                                                return fin_p

                                            def _rem_budget_p() -> int:
                                                nonlocal _cached_bver_p, _cached_end_p
                                                cur_bv = coord_sf.bisect_version
                                                if cur_bv != _cached_bver_p:
                                                    with state_lock:
                                                        _cached_end_p = tail_c["end"]
                                                        _cached_bver_p = coord_sf.bisect_version
                                                return max(0, (_cached_end_p - (pos_p + len(wbuf_p))) + 1)

                                            try:
                                                for data_p in self._iter_http_stream(
                                                    r_p,
                                                    worker_stop,
                                                    initial_offset=max(0, pos_p - last_start),
                                                    remaining_fn=_rem_budget_p,
                                                ):
                                                    if not data_p:
                                                        continue
                                                    if worker_stop():
                                                        _flush_p()
                                                        return
                                                    if coord_sf.bisect_version != _cached_bver_p:
                                                        with state_lock:
                                                            _cached_end_p = tail_c["end"]
                                                            _cached_bver_p = coord_sf.bisect_version
                                                    end_p = _cached_end_p
                                                    rem_p = (end_p - (pos_p + len(wbuf_p))) + 1
                                                    if rem_p <= 0:
                                                        _flush_p()
                                                        break
                                                    if len(data_p) > rem_p:
                                                        data_p = data_p[:rem_p]
                                                    if not data_p:
                                                        _flush_p()
                                                        break
                                                    self._limiter.consume(len(data_p), worker_stop)
                                                    if worker_stop():
                                                        _flush_p()
                                                        return
                                                    wbuf_p.extend(data_p)
                                                    if (
                                                        len(wbuf_p) >= self._limiter.effective_flush_bytes(
                                                            max(0, pos_p - last_start) + len(wbuf_p)
                                                        )
                                                        or (time.monotonic() - last_flush_p) >= 0.1
                                                        or (pos_p + len(wbuf_p)) > end_p
                                                    ):
                                                        if _flush_p() and end_p < req_end_p:
                                                            break
                                                _flush_p()
                                            finally:
                                                if wbuf_p:
                                                    _flush_p()
                                                with state_lock:
                                                    healthy_workers.discard(tail_id)

                                        # r_p is now closed and its warm keep-alive socket is back in cli_p's pool!
                                        if multi_active[0] and assigned_tail_id is not None and not worker_stop():
                                            tail_id_post = assigned_tail_id
                                            with state_lock:
                                                end_p_post = chunks[tail_id_post]["end"]
                                                pos_p_post = chunks[tail_id_post]["current"]
                                            if pos_p_post > end_p_post:
                                                if end_p_post == total_bytes - 1:
                                                    tail_ready[0] = True
                                                    _check_tail_archive()
                                                reused_warm_cli = True
                                                cli_p.timeout = httpx.Timeout(30.0, connect=10.0)
                                                _steal_range_worker(
                                                    tail_id_post,
                                                    None,
                                                    initially_healthy=True,
                                                    reuse_client=cli_p,
                                                )

                                    # Close probe stream & client BEFORE retrying an incomplete tail so we never hold an extra server socket!
                                    if not reused_warm_cli and multi_active[0] and assigned_tail_id is not None and not worker_stop():
                                        tail_id_post = assigned_tail_id
                                        with state_lock:
                                            end_p_post = chunks[tail_id_post]["end"]
                                            pos_p_post = chunks[tail_id_post]["current"]
                                        if pos_p_post <= end_p_post:
                                            _steal_range_worker(tail_id_post, tail_id_post, initially_healthy=True)
                                        else:
                                            if end_p_post == total_bytes - 1 and pos_p_post > end_p_post:
                                                tail_ready[0] = True
                                                _check_tail_archive()
                                            _steal_range_worker(tail_id_post, None, initially_healthy=True)
                                except _InsufficientDiskSpaceError as d_exc:
                                    with state_lock:
                                        worker_errors.append(d_exc)
                                        abort_ev.set()
                                        work_cond.notify_all()
                                    probe_settled_ev.set()
                                except Exception as p_exc:
                                    if not multi_active[0]:
                                        probe_rejected[0] = True
                                        # Do not poison host cap to 1 after 206 is already proven (e.g. local DB/preallocate failure),
                                        # or on user pause/cancel, conn0 completion, or transient timeout.
                                        if (
                                            not proven_206
                                            and not worker_stop()
                                            and not conn0_done.is_set()
                                            and not isinstance(p_exc, httpx.TimeoutException)
                                        ):
                                            self._record_runtime_host_cap(cap_keys, 1)
                                        probe_settled_ev.set()
                                    elif assigned_tail_id is not None:
                                        # Tail stream broke after multi_active was already established: retry via range worker
                                        with state_lock:
                                            tail_rem = chunks[assigned_tail_id]["current"] <= chunks[assigned_tail_id]["end"]
                                        if tail_rem and not worker_stop():
                                            _steal_range_worker(assigned_tail_id, assigned_tail_id, initially_healthy=True)
                                finally:
                                    probe_client_ref[0] = None
                                    if multi_active[0] and assigned_tail_id is not None:
                                        coord_sf.release_worker(assigned_tail_id)

                            def monitor_progress() -> None:
                                while not (monitor_stop.is_set() or worker_stop()):
                                    now = time.monotonic()
                                    with state_lock:
                                        bps = meter.sample(now)
                                        is_mc = multi_active[0]
                                        total_done = sum(c["current"] - c["start"] for c in chunks)
                                        snap_ch = [dict(c) for c in chunks] if is_mc else []
                                    delta_q = total_done - last_recorded[0]
                                    if host_key and delta_q > 0 and (
                                        delta_q >= QUOTA_FLUSH_BYTES or (now - last_quota_flush[0]) >= 5.0
                                    ):
                                        self.quotas.record_transfer(host_key, delta_q)
                                        last_recorded[0] = total_done
                                        last_quota_flush[0] = now
                                    eta = int((total_bytes - total_done) / bps) if (total_bytes > total_done and bps > 1) else 0
                                    persist_sf: tuple[int, int, float, int, list[dict[str, int]] | None] | None = None
                                    with self._lock:
                                        self._last_progress_ts[download_id] = now
                                        it_m = self._items.get(download_id)
                                        if it_m and it_m.status == "downloading" and not (monitor_stop.is_set() or worker_stop()):
                                            it_m.downloaded_bytes = total_done
                                            if total_bytes > 0:
                                                it_m.total_bytes = total_bytes
                                            it_m.speed_bps = bps
                                            it_m.eta_seconds = eta
                                            if is_mc:
                                                it_m.chunks = snap_ch
                                            if now - last_persist[0] >= 1.5:
                                                last_persist[0] = now
                                                persist_sf = (
                                                    it_m.total_bytes,
                                                    total_done,
                                                    bps,
                                                    eta,
                                                    snap_ch if is_mc else None,
                                                )
                                    if persist_sf is not None:
                                        self.db.update_download_progress(
                                            download_id,
                                            total_bytes=persist_sf[0],
                                            downloaded_bytes=persist_sf[1],
                                            speed_bps=persist_sf[2],
                                            eta_seconds=persist_sf[3],
                                            chunks=persist_sf[4],
                                        )
                                    self._emit_update()
                                    if total_bytes > 0 and total_done >= total_bytes:
                                        break
                                    time.sleep(0.2)

                            try:
                                monitor = threading.Thread(target=monitor_progress, daemon=True)
                                monitor.start()
                                probe_thread: threading.Thread | None = None
                                if can_probe:
                                    probe_thread = threading.Thread(target=_probe_and_scale, daemon=True)
                                    probe_thread.start()
                            except Exception:
                                monitor_stop.set()
                                abort_ev.set()
                                if not fd_closed[0]:
                                    fd_closed[0] = True
                                    os.close(fd)
                                raise

                            conn0_err: Exception | None = None
                            pos0 = 0
                            waited_probe = False
                            wbuf0 = bytearray()
                            last_flush0 = time.monotonic()

                            def _on_sf_head_written(prev_pos0: int, written0: bytes) -> None:
                                if not head_checked[0] and prev_pos0 < 8192:
                                    head_buf.extend(written0[: max(0, 8192 - len(head_buf))])
                                    if len(head_buf) >= 64:
                                        res_enc = self._check_incoming_archive_bytes(
                                            download_id, bytes(head_buf), total_bytes=total_bytes
                                        )
                                        if res_enc is not None or len(head_buf) >= 8192:
                                            head_checked[0] = True

                            _cached_bver_0 = coord_sf.bisect_version
                            _cached_end_0 = chunks[0]["end"]

                            def _flush0() -> bool:
                                nonlocal pos0, last_flush0, _cached_end_0
                                had0 = bool(wbuf0)
                                pos0, end0_now, fin0 = coord_sf.flush_coalesced_buffer(
                                    fd,
                                    0,
                                    pos0,
                                    wbuf0,
                                    io_fallback_lock=io_fallback_lock,
                                    meter=meter,
                                    on_written=_on_sf_head_written if not head_checked[0] else None,
                                )
                                _cached_end_0 = end0_now
                                if had0:
                                    last_flush0 = time.monotonic()
                                    if pos0 >= min(8192, total_bytes) and tail_ready[0] and not tail_checked[0]:
                                        _check_tail_archive()
                                return fin0

                            def _rem_budget_0() -> int:
                                nonlocal _cached_bver_0, _cached_end_0
                                cur_bv = coord_sf.bisect_version
                                if cur_bv != _cached_bver_0:
                                    with state_lock:
                                        _cached_end_0 = chunks[0]["end"]
                                        _cached_bver_0 = coord_sf.bisect_version
                                return max(0, (_cached_end_0 - (pos0 + len(wbuf0))) + 1)

                            try:
                                try:
                                    first_cap0 = HTTP_SLICE_THROTTLED if (can_probe and total_bytes < 8 * 1024 * 1024) else 0
                                    for data0 in self._iter_http_stream(
                                        resp0,
                                        worker_stop,
                                        initial_offset=0,
                                        first_slice_cap=first_cap0,
                                        remaining_fn=_rem_budget_0,
                                    ):
                                        if not data0:
                                            continue
                                        if worker_stop():
                                            _flush0()
                                            break
                                        if coord_sf.bisect_version != _cached_bver_0:
                                            with state_lock:
                                                _cached_end_0 = chunks[0]["end"]
                                                _cached_bver_0 = coord_sf.bisect_version
                                        cur_end0 = _cached_end_0
                                        rem0 = (cur_end0 - (pos0 + len(wbuf0))) + 1
                                        if rem0 <= 0:
                                            _flush0()
                                            break
                                        if len(data0) > rem0:
                                            data0 = data0[:rem0]
                                        if self._limiter._rate_bps > 0:
                                            self._limiter.consume(len(data0), worker_stop)
                                            if worker_stop():
                                                _flush0()
                                                break
                                        wbuf0.extend(data0)
                                        # Brief yield on small files (<8 MiB) so fast/local servers split cleanly before conn0 finishes
                                        need_probe_wait = can_probe and not waited_probe and total_bytes < 8 * 1024 * 1024 and (pos0 + len(wbuf0)) >= 65536
                                        if (
                                            need_probe_wait
                                            or len(wbuf0) >= self._limiter.effective_flush_bytes(pos0 + len(wbuf0))
                                            or (time.monotonic() - last_flush0) >= 0.1
                                            or (pos0 + len(wbuf0)) > cur_end0
                                        ):
                                            if _flush0():
                                                break
                                            if need_probe_wait:
                                                waited_probe = True
                                                probe_settled_ev.wait(timeout=0.06 if os.name == "nt" else 0.04)
                                    _flush0()
                                except Exception as exc0:
                                    if wbuf0:
                                        try:
                                            _flush0()
                                        except Exception:
                                            pass
                                    if isinstance(exc0, _InsufficientDiskSpaceError):
                                        abort_ev.set()
                                        with state_lock:
                                            work_cond.notify_all()
                                    conn0_err = exc0
                                finally:
                                    # Close resp0 & client0 IMMEDIATELY so Connection 0 releases its server slot and pooled sockets
                                    # before stealing chunks or waiting for peer workers.
                                    try:
                                        resp0.close()
                                    except Exception:
                                        pass
                                    try:
                                        client0.close()
                                    except Exception:
                                        pass
                                    conn0_done.set()
                                    with state_lock:
                                        healthy_workers.discard(0)
                                        mc_was_active = multi_active[0]
                                    # If conn0 finished the whole file while probe is still running, cooperatively cancel
                                    # clients supporting thread-safe cancel() (e.g. CurlCffiHttpClient) and let
                                    # probe_thread's `with` block close cli_p cleanly (never call httpx.Client.close() cross-thread).
                                    if not mc_was_active and probe_client_ref[0] is not None:
                                        p_cli = probe_client_ref[0]
                                        cancel_fn = getattr(p_cli, "cancel", None)
                                        if callable(cancel_fn):
                                            try:
                                                cancel_fn()
                                            except Exception:
                                                pass

                                # If Connection 0 finished its slice in multi-chunk mode, help steal, bisect, or rescue stragglers
                                if multi_active[0] and not worker_stop():
                                    with state_lock:
                                        end0_now = chunks[0]["end"]
                                    if conn0_err is not None or pos0 <= end0_now:
                                        _steal_range_worker(0, 0, initially_healthy=True)
                                        conn0_err = None
                                    else:
                                        _steal_range_worker(0, None, initially_healthy=True)
                                else:
                                    coord_sf.release_worker(0)

                                # Wait for probe & all spawned middle workers before closing fd; do not block
                                # completion on a tarpitted probe that never entered multi-chunk or touched fd.
                                if probe_thread is not None:
                                    with state_lock:
                                        must_wait_probe = multi_active[0] or probe_using_fd[0]
                                    if must_wait_probe:
                                        probe_thread.join()
                                    else:
                                        probe_thread.join(timeout=0.15)
                                        with state_lock:
                                            if multi_active[0] or probe_using_fd[0]:
                                                must_wait_probe = True
                                        if must_wait_probe:
                                            probe_thread.join()
                                while True:
                                    with state_lock:
                                        pending_threads = [t for t in spawned_threads if t.is_alive()]
                                    if not pending_threads:
                                        break
                                    for t_w in pending_threads:
                                        t_w.join(timeout=0.5)
                            finally:
                                monitor_stop.set()
                                monitor.join(timeout=1.5)
                                if not multi_active[0] and total_bytes > 0 and pos0 >= total_bytes:
                                    tail_ready[0] = True
                                    _check_tail_archive()
                                with state_lock:
                                    final_done = sum(c["current"] - c["start"] for c in chunks)
                                    is_mc_final = multi_active[0]
                                    final_chunks = [dict(c) for c in chunks] if is_mc_final else []
                                if host_key and final_done > last_recorded[0]:
                                    self.quotas.record_transfer(host_key, final_done - last_recorded[0])
                                # CRITICAL: Truncate preallocated file on disk BEFORE clearing chunks in SQLite so SIGKILL
                                # between the two can NEVER leave chunks=[] alongside a full-size zero-filled .aetherpart!
                                if not is_mc_final:
                                    try:
                                        if os.fstat(fd).st_size != final_done:
                                            os.ftruncate(fd, final_done)
                                    except OSError:
                                        pass
                                if not fd_closed[0]:
                                    fd_closed[0] = True
                                    os.close(fd)
                                if (
                                    not is_mc_final
                                    and final_done == 0
                                    and (should_stop() or conn0_err is not None or bool(worker_errors))
                                ):
                                    try:
                                        _safe_unlink(part_path)
                                    except OSError:
                                        pass
                                with self._lock:
                                    it_fin = self._items.get(download_id)
                                    if it_fin:
                                        it_fin.downloaded_bytes = final_done
                                        if total_bytes > 0:
                                            it_fin.total_bytes = total_bytes
                                        it_fin.chunks = final_chunks
                                        self.db.upsert_download(it_fin)

                            if cancel_ev.is_set():
                                raise _DownloadCancelled()
                            if pause_ev.is_set() or self._stop_manager.is_set():
                                raise _DownloadPaused()

                            for werr in worker_errors:
                                if isinstance(
                                    werr,
                                    (
                                        _QuotaCooldownError,
                                        _InsufficientDiskSpaceError,
                                        _PermanentHttpError,
                                        _HtmlResponseError,
                                        httpx.ProxyError,
                                    ),
                                ):
                                    raise werr
                            if worker_errors:
                                if multi_active[0] and total_bytes > 0 and not any(
                                    isinstance(
                                        e,
                                        (
                                            _QuotaCooldownError,
                                            _HtmlResponseError,
                                            _PermanentHttpError,
                                            _InsufficientDiskSpaceError,
                                            httpx.ProxyError,
                                        ),
                                    )
                                    for e in worker_errors
                                ):
                                    return (
                                        "multi_chunk",
                                        stream_url,
                                        stream_extra_headers,
                                        part_path,
                                        total_bytes,
                                        min(max_chunks, max(2, len(final_chunks))),
                                    )
                                raise worker_errors[0]

                            if isinstance(conn0_err, _InsufficientDiskSpaceError):
                                raise conn0_err

                            if not multi_active[0] and (
                                conn0_err is not None or (total_bytes > 0 and final_done < total_bytes)
                            ):
                                if probe_rejected[0]:
                                    self._record_runtime_host_cap(cap_keys, 1)
                                return (
                                    "single_stream",
                                    stream_url,
                                    stream_extra_headers,
                                    part_path,
                                    ("bytes" in ar_low),
                                )

                            if multi_active[0] and total_bytes > 0 and final_done < total_bytes:
                                return (
                                    "multi_chunk",
                                    stream_url,
                                    stream_extra_headers,
                                    part_path,
                                    total_bytes,
                                    min(max_chunks, max(2, len(final_chunks))),
                                )
                            if multi_active[0] and hit_concurrency_cap[0] and peak_healthy[0] >= 1:
                                self._record_runtime_host_cap(cap_keys, peak_healthy[0])
                            elif multi_active[0] and not should_stop() and (total_bytes <= 0 or final_done >= total_bytes):
                                self._record_runtime_host_clean(cap_keys)
                            return None
                    except (
                        _DownloadCancelled,
                        _DownloadPaused,
                        _QuotaCooldownError,
                        _HtmlResponseError,
                        _PermanentHttpError,
                        _InsufficientDiskSpaceError,
                        httpx.ProxyError,
                    ):
                        raise
                    except (httpx.ConnectError, httpx.ConnectTimeout) as c_exc:
                        if should_stop():
                            if cancel_ev.is_set():
                                raise _DownloadCancelled()
                            raise _DownloadPaused()
                        # If curl_cffi failed at connect/TLS/ECH, immediately fall back to plain httpx instead of
                        # stalling retries (critical for Cloudflare/Fileq pre-intercept verdict speed!).
                        if use_cffi_sf:
                            use_cffi_sf = False
                            switch_to_cffi_now = True
                            break
                        if proxy_url or local_address or self._has_preintercept_verdict(download_id):
                            raise c_exc
                        attempt += 1
                        if attempt > MAX_CHUNK_RETRIES:
                            raise c_exc
                        self._sleep_interruptible(float(attempt * 1.5), should_stop)
                    except Exception as exc:
                        if should_stop():
                            if cancel_ev.is_set():
                                raise _DownloadCancelled()
                            raise _DownloadPaused()
                        attempt += 1
                        if attempt > MAX_CHUNK_RETRIES:
                            raise exc
                        self._sleep_interruptible(float(attempt * 1.5), should_stop)
            if not switch_to_cffi_now:
                return None
