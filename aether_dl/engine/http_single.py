# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""HTTP probing, adaptive concurrency caps, single-stream transfer & `curl_cffi` TLS fallback mixin."""

from __future__ import annotations

from collections.abc import Iterator
import os
from pathlib import Path
import re
import threading
import time
from typing import Any, Callable
from urllib.parse import urljoin, urlparse

import httpx

from ..fs_io import (
    _DownloadCancelled,
    _DownloadPaused,
    _InsufficientDiskSpaceError,
    _allocated_disk_bytes,
    _fs_exists,
    _fs_mkdir,
    _fs_stat,
    _is_disk_full_error,
    _safe_replace,
    _safe_unlink,
    _unique_target_path,
    _win_long_fs_path,
)
from ..host_resolvers import HostCooldownDetected
from ..link_analyzer import normalize_share_url
from ..mega_engine import parse_retry_after_header
from ..net_utils import (
    USER_AGENT,
    _cookie_eff_request_host,
    _derive_chrome_client_hints,
    _infer_cffi_impersonate,
    _url_origin_tuple,
    apply_stream_tcp_nodelay,
    callable_accepts_kwarg,
    has_curl_cffi,
    infer_category,
    is_internal_url,
    is_loopback_url,
    make_cffi_http_client,
    merge_cookie_header_into_jar,
    normalize_proxy_url,
    origin_referer,
    parse_content_disposition,
)
from ..quotas import host_key_from_url
from .constants import (
    CHUNK_THRESHOLD_BYTES,
    DEBRID_CDN_HINTS,
    HOST_CAP_TTL_SECONDS,
    HTTP_SLICE_BASE,
    HTTP_SLICE_MAX,
    HTTP_SLICE_MID,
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
    _is_http_client_mocked,
    is_file_host,
    load_cookie_jar,
    make_http_client,
)
from .limiter import SpeedMeter


class _HttpSingleAndProbeMixin:
    """HTTP header construction, host cap discovery, `_download_http` orchestrator, and single-stream runner."""

    def _adaptive_http_slice_bytes(self, transferred_bytes: int = 0) -> int:
        if self._limiter._rate_bps > 0:
            return self._limiter.effective_flush_bytes(transferred_bytes)
        if transferred_bytes >= 16 * 1024 * 1024:
            return HTTP_SLICE_MAX
        if transferred_bytes >= 2 * 1024 * 1024:
            return HTTP_SLICE_MID
        return HTTP_SLICE_BASE

    def _iter_http_stream(
        self,
        resp: Any,
        stop_check: Callable[[], bool] | None = None,
        *,
        initial_offset: int = 0,
        first_slice_cap: int = 0,
        remaining_fn: Callable[[], int] | None = None,
    ) -> Iterator[bytes]:
        """Yield zero-double-copy stream chunks directly into caller `wbuf` (saving ~2 MiB/MiB of heap churn).

        Uses zero-decoder `iter_raw()` on `identity` streams, enforces `remaining_fn` without prematurely
        killing HTTP/1.1 `h11.EndOfMessage` keep-alive transitions, and caps piece sizes when rate-limited.
        """
        first_yielded = False
        use_raw = (
            isinstance(resp, httpx.Response)
            and callable(getattr(resp, "iter_raw", None))
            and not getattr(resp, "is_stream_consumed", False)
            and not getattr(resp, "is_closed", False)
            and not hasattr(resp, "_content")
            and (resp.headers.get("content-encoding") or "").strip().lower() in ("", "identity")
        )
        raw_iter = resp.iter_raw() if use_raw else resp.iter_bytes()
        for chunk in raw_iter:
            if not chunk:
                continue
            if stop_check is not None and stop_check():
                return
            if remaining_fn is not None:
                rem_budget = remaining_fn()
                if rem_budget <= 0:
                    return
                if len(chunk) > rem_budget:
                    yield chunk[:rem_budget]
                    return
            # Sub-slice only when an explicit speed cap or initial probe cap is active and chunk exceeds it
            piece_cap = 0
            if not first_yielded and first_slice_cap > 0:
                piece_cap = first_slice_cap
            elif self._limiter._rate_bps > 0:
                piece_cap = self._limiter.effective_flush_bytes(initial_offset)
            if piece_cap > 0 and len(chunk) > piece_cap:
                mv = memoryview(chunk)
                off = 0
                n_ch = len(chunk)
                while off < n_ch:
                    step = piece_cap if (not first_yielded and first_slice_cap > 0) else (
                        self._limiter.effective_flush_bytes(initial_offset) if self._limiter._rate_bps > 0 else n_ch
                    )
                    if step <= 0:
                        step = n_ch
                    end_off = min(n_ch, off + step)
                    first_yielded = True
                    yield bytes(mv[off:end_off]) if (off > 0 or end_off < n_ch) else chunk
                    off = end_off
                    if stop_check is not None and stop_check():
                        return
            else:
                first_yielded = True
                yield chunk
                if stop_check is not None and stop_check():
                    return

    def _http_headers(self, url: str, extra: dict[str, str] | None = None) -> dict[str, str]:
        headers = {
            "User-Agent": USER_AGENT,
            "Accept-Encoding": "identity",
        }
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
            raw_resolved = (item.resolved_url or "").strip()
            is_unresolved = (not raw_resolved) or (raw_resolved == orig_url)
            url = normalize_share_url(raw_resolved or orig_url)
            extra_headers = dict(item.extra_headers or {})
            save_dir = Path(item.save_dir)
            _fs_mkdir(save_dir, parents=True, exist_ok=True)
            reserved = self._reserved_filenames(save_dir, download_id)
            part_candidate = save_dir / f"{item.filename}.aetherpart"
            part_exists = _fs_exists(part_candidate)
            resuming = part_exists and (bool(item.chunks) or item.downloaded_bytes > 0) and (
                item.filename.lower() not in reserved
            )
            if resuming:
                target_path = save_dir / item.filename
            else:
                if item.filename.lower() not in reserved and part_exists:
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
            desired_chunks = self.settings.chunks_per_download
            quality_label = item.quality_label

        def should_stop() -> bool:
            return pause_ev.is_set() or cancel_ev.is_set() or self._stop_manager.is_set()

        if quality_label == "Captured":
            # Skip slow ~1.65s desktop browser cookie extraction & 1,994-cookie pollution for fresh
            # captured sessions whose exact browser cookies were just exported by CDP/WebKit.
            try:
                from .. import cookies as _ck_mod
                _cap_jar_fn = getattr(_ck_mod, "load_capture_cookie_jar", None)
                if callable(_cap_jar_fn) and not hasattr(load_cookie_jar, "_mock_name"):
                    cookie_jar = _cap_jar_fn()
                else:
                    cookie_jar = load_cookie_jar("", "")
            except Exception:
                cookie_jar = load_cookie_jar("", "")
        else:
            cookie_jar = load_cookie_jar(self.settings.cookies_browser, self.settings.cookies_file)

        # Refresh host-specific direct URL & headers ONLY when unresolved (raw resolved_url empty or == orig_url);
        # expired resolved URLs refresh on demand via _refresh_expired_host_url() on HTTP 403/410.
        is_debrid = quality_label == "Debrid Direct"
        skip_re_resolve = (is_debrid or quality_label == "Captured") and not is_unresolved
        needs_re_resolve = is_file_host(orig_url) or (is_debrid and is_unresolved)
        if not skip_re_resolve and needs_re_resolve and is_unresolved:
            size_mismatch = False
            try:
                resolved_list: list[Any] = []
                if is_file_host(orig_url):
                    resolved_list = (
                        self._call_resolve_file_host(
                            orig_url,
                            cookie_jar=cookie_jar,
                            proxy_url=proxy_url,
                            local_address=local_address,
                        )
                        or []
                    )
                elif is_debrid:
                    if not (
                        self.settings.debrid_provider
                        and self.settings.debrid_provider != "none"
                        and (self.settings.debrid_api_key or "").strip()
                    ):
                        raise RuntimeError("Debrid provider is not configured — cannot re-resolve Debrid download link.")
                    from ..debrid import unrestrict_link

                    if proxy_url:
                        deb_kw: dict[str, Any] = {}
                        if callable_accepts_kwarg(unrestrict_link, "proxy_url"):
                            deb_kw["proxy_url"] = proxy_url
                        if callable_accepts_kwarg(unrestrict_link, "raise_on_transport_error"):
                            deb_kw["raise_on_transport_error"] = True
                        deb_item = unrestrict_link(
                            self.settings.debrid_provider,
                            self.settings.debrid_api_key,
                            orig_url,
                            **deb_kw,
                        )
                    else:
                        deb_item = unrestrict_link(
                            self.settings.debrid_provider,
                            self.settings.debrid_api_key,
                            orig_url,
                        )
                    if deb_item is None:
                        raise RuntimeError("Debrid provider could not unrestrict this link.")
                    resolved_list = [deb_item]
                if resolved_list:
                    first = next((x for x in resolved_list if x.filename == target_path.name), resolved_list[0])
                    if first.status == "error":
                        raise RuntimeError(first.error or "Failed to resolve host download link")
                    if first.resolved_url:
                        url = first.resolved_url
                        extra_headers = dict(first.extra_headers or {})
                        size_mismatch = False
                        with self._lock:
                            it_chk_sz = self._items.get(download_id)
                            if (
                                it_chk_sz is not None
                                and first.size_bytes > 0
                                and it_chk_sz.total_bytes > 0
                                and first.size_bytes != it_chk_sz.total_bytes
                            ):
                                size_mismatch = True
                        if size_mismatch:
                            for stale_p in {part_path, self._active_part_paths.get(download_id)}:
                                if stale_p is not None and _fs_exists(stale_p):
                                    _safe_unlink(stale_p)  # propagate OSError: never clear chunks/validators over stale file
                            resuming = False
                        with self._lock:
                            it = self._items.get(download_id)
                            if it:
                                it.resolved_url = url
                                it.extra_headers = extra_headers
                                if first.speed_tier == "debrid":
                                    is_debrid = True
                                    it.quality_label = "Debrid Direct"
                                    it.host_key = ""
                                elif first.host_key:
                                    it.host_key = first.host_key
                                if size_mismatch:
                                    it.chunks = []
                                    it.downloaded_bytes = 0
                                    it.etag = ""
                                    it.last_modified = ""
                                    it.total_bytes = first.size_bytes
                                elif first.size_bytes > 0 and it.total_bytes == 0:
                                    it.total_bytes = first.size_bytes
                                if (
                                    not resuming
                                    and first.filename
                                    and (
                                        "." not in orig_filename
                                        or orig_filename.lower() == (urlparse(orig_url).hostname or "").lower()
                                        or orig_filename.lower().endswith((".html", ".htm", ".php"))
                                    )
                                ):
                                    res_now = self._reserved_filenames(save_dir, download_id)
                                    new_tp = _unique_target_path(save_dir, first.filename, reserved=res_now)
                                    it.filename = new_tp.name
                                    it.category = infer_category(it.filename)
                                    self._active_part_paths[download_id] = Path(f"{save_dir / it.filename}.aetherpart")
                                if first.supports_range:
                                    it.supports_range = True
                                self.db.upsert_download(it)
            except (_QuotaCooldownError, _PermanentHttpError, _InsufficientDiskSpaceError, _DownloadCancelled, _DownloadPaused):
                raise
            except HostCooldownDetected as hcd:
                raise _QuotaCooldownError(
                    hcd.wait_seconds,
                    hcd.host_key or host_key_from_url(orig_url) or "http",
                    hcd.message,
                    exact=hcd.exact,
                ) from hcd
            except httpx.ProxyError:
                raise
            except (httpx.ConnectError, httpx.ConnectTimeout):
                if proxy_url or local_address:
                    raise
            except RuntimeError:
                raise
            except OSError:
                if size_mismatch:
                    raise
            except Exception:
                pass

        with self._lock:
            item = self._items.get(download_id)
            if item is None or cancel_ev.is_set():
                raise _DownloadCancelled()
            url = normalize_share_url(item.resolved_url or item.url)
            extra_headers = dict(item.extra_headers or {})
            target_path = Path(item.save_dir) / item.filename
            part_path = Path(f"{target_path}.aetherpart")
            total_bytes = item.total_bytes
            supports_range = item.supports_range
            has_saved_chunks = bool(item.chunks) and _fs_exists(part_path)
            quality_label = item.quality_label
            is_debrid = quality_label == "Debrid Direct"
            host_key = "" if is_debrid else (item.host_key or host_key_from_url(orig_url) or host_key_from_url(url))
            if host_key and not item.host_key and not is_debrid:
                item.host_key = host_key
                self.db.upsert_download(item)

        if total_bytes > 0:
            existing_alloc = _allocated_disk_bytes(part_path) if _fs_exists(part_path) else 0
            _ensure_disk_space(save_dir, total_bytes, already_allocated=existing_alloc)

        eff_chunks = self._effective_chunks_for_item(
            orig_url,
            url,
            host_key,
            desired_chunks,
            quality_label=quality_label,
            supports_range=supports_range,
        )
        prem_mc = bool(getattr(self.settings, "premium_multi_chunk", False))
        is_strict_host = (
            not prem_mc
            and not is_debrid
            and (
                (host_key or "").lower() in SINGLE_CONNECTION_HOSTS
                or any(
                    _host_matches_token((urlparse(u).hostname or "").lower(), tok)
                    for u in (orig_url, url)
                    for tok in SINGLE_CONNECTION_HOSTS
                )
            )
        )
        # Upgrade resumed single-stream Range downloads to multi-chunk if significant remaining bytes exist
        if (
            resuming
            and not has_saved_chunks
            and supports_range
            and eff_chunks > 1
            and not is_strict_host
            and total_bytes >= CHUNK_THRESHOLD_BYTES
            and _fs_exists(part_path)
        ):
            existing_single = _fs_stat(part_path).st_size
            rem_single = total_bytes - existing_single
            if 0 < existing_single < total_bytes and rem_single >= CHUNK_THRESHOLD_BYTES:
                step_r = rem_single // eff_chunks
                upgraded_chunks: list[dict[str, int]] = []
                for idx in range(eff_chunks):
                    c_start = 0 if idx == 0 else (existing_single + idx * step_r)
                    c_end = (total_bytes - 1) if idx == eff_chunks - 1 else (existing_single + (idx + 1) * step_r - 1)
                    c_cur = existing_single if idx == 0 else c_start
                    upgraded_chunks.append({"id": idx, "start": c_start, "end": c_end, "current": c_cur})
                with self._lock:
                    it_up = self._items.get(download_id)
                    if it_up:
                        it_up.chunks = upgraded_chunks
                        self.db.upsert_download(it_up)
                has_saved_chunks = True

        use_multi_chunk = (
            eff_chunks > 1
            and total_bytes >= CHUNK_THRESHOLD_BYTES
            and (has_saved_chunks or (supports_range and not resuming and not is_strict_host))
        )
        # CRITICAL: If a preallocated multi-chunk .aetherpart is resuming in single-stream mode (e.g., eff_chunks dropped to 1),
        # truncate on disk FIRST, then clear chunks in DB so SIGKILL between the two can NEVER expose zero-filled extents as 100%!
        if not use_multi_chunk and has_saved_chunks:
            keep_prefix = 0
            with self._lock:
                it_tr = self._items.get(download_id)
                saved_chunks = list(it_tr.chunks) if (it_tr and it_tr.chunks) else []
            if saved_chunks and _fs_exists(part_path):
                for ch in sorted(saved_chunks, key=lambda c: c.get("start", 0)):
                    if ch.get("start", 0) != keep_prefix:
                        break
                    cur = max(ch.get("start", 0), int(ch.get("current", 0)))
                    keep_prefix = cur
                    if cur <= int(ch.get("end", -1)):
                        break
                try:
                    keep_prefix = min(keep_prefix, _fs_stat(part_path).st_size)
                except OSError:
                    keep_prefix = 0
            # A failed truncate+unlink (e.g. AV/indexer lock) must propagate: clearing chunks over a still-preallocated
            # zero-filled .aetherpart would let the single-stream path promote it as "completed".
            if keep_prefix > 0 and _fs_exists(part_path):
                try:
                    os.truncate(_win_long_fs_path(part_path), keep_prefix)
                except OSError:
                    keep_prefix = 0
                    _safe_unlink(part_path)
            else:
                keep_prefix = 0
                _safe_unlink(part_path)
            with self._lock:
                it_tr = self._items.get(download_id)
                if it_tr:
                    it_tr.chunks = []
                    it_tr.downloaded_bytes = keep_prefix
                    self.db.upsert_download(it_tr)
            has_saved_chunks = False
            resuming = keep_prefix > 0 and _fs_exists(part_path)

        use_stream_first = (
            not use_multi_chunk
            and eff_chunks > 1
            and not resuming
            and (total_bytes == 0 or (total_bytes >= CHUNK_THRESHOLD_BYTES and (not supports_range or is_strict_host)))
        )

        expect_file = bool(
            is_file_host(orig_url) or host_key or is_debrid or quality_label == "Captured"
        ) and not target_path.name.lower().endswith((".html", ".htm", ".xhtml"))

        def _refresh_expired_host_url() -> tuple[str, dict[str, str]] | None:
            if not is_file_host(orig_url) and not is_debrid:
                return None
            try:
                refreshed: list[Any] = []
                if is_file_host(orig_url):
                    refreshed = (
                        self._call_resolve_file_host(
                            orig_url,
                            cookie_jar=cookie_jar,
                            proxy_url=proxy_url,
                            local_address=local_address,
                            fallback_host_key=host_key,
                        )
                        or []
                    )
                elif (
                    is_debrid
                    and self.settings.debrid_provider
                    and self.settings.debrid_provider != "none"
                    and (self.settings.debrid_api_key or "").strip()
                ):
                    from ..debrid import unrestrict_link

                    if proxy_url:
                        deb_kw_ref: dict[str, Any] = {}
                        if callable_accepts_kwarg(unrestrict_link, "proxy_url"):
                            deb_kw_ref["proxy_url"] = proxy_url
                        if callable_accepts_kwarg(unrestrict_link, "raise_on_transport_error"):
                            deb_kw_ref["raise_on_transport_error"] = True
                        deb_item = unrestrict_link(
                            self.settings.debrid_provider,
                            self.settings.debrid_api_key,
                            orig_url,
                            **deb_kw_ref,
                        )
                    else:
                        deb_item = unrestrict_link(
                            self.settings.debrid_provider,
                            self.settings.debrid_api_key,
                            orig_url,
                        )
                    if deb_item is not None:
                        refreshed = [deb_item]
                if not refreshed:
                    return None
                cand = next((x for x in refreshed if x.filename == target_path.name), refreshed[0])
                new_hdrs = dict(cand.extra_headers or {})
                if cand.status == "ready" and cand.resolved_url and (cand.resolved_url != url or new_hdrs != extra_headers):
                    new_u = cand.resolved_url
                    with self._lock:
                        it = self._items.get(download_id)
                        if it:
                            if new_u != url:
                                it.etag = ""
                                it.last_modified = ""
                            it.resolved_url = new_u
                            it.extra_headers = new_hdrs
                            self.db.upsert_download(it)
                    return new_u, new_hdrs
            except (_QuotaCooldownError, httpx.ProxyError, httpx.ConnectError, httpx.ConnectTimeout):
                raise
            except Exception:
                pass
            return None

        def _execute_multi_chunk_with_stepdown(
            mc_url: str,
            mc_headers: dict[str, str],
            mc_part: Path,
            mc_total: int,
            mc_chunks: int,
            mc_supports_range: bool,
        ) -> None:
            cur_chunks = mc_chunks
            url_refreshed_mc = False
            cffi_retried_mc = False
            mc_force_cffi = False
            if_range_restarts = 0
            last_if_range_total = -1
            same_total_if_range_count = 0
            fallback_single = False
            single_preserve_range = mc_supports_range
            while cur_chunks > 1:
                try:
                    self._run_multi_chunk_http(
                        download_id,
                        mc_url,
                        mc_headers,
                        mc_part,
                        mc_total,
                        cur_chunks,
                        pause_ev,
                        cancel_ev,
                        should_stop,
                        host_key=host_key,
                        cookies=cookie_jar,
                        expect_file=expect_file,
                        proxy_url=proxy_url,
                        local_address=local_address,
                        force_cffi=mc_force_cffi,
                    )
                    if mc_force_cffi:
                        self.mark_cffi_tls_host(orig_url, mc_url, host_key)
                    break
                except _HtmlResponseError:
                    if (
                        not cffi_retried_mc
                        and has_curl_cffi()
                        and not self._should_use_cffi_tls(orig_url, mc_url, host_key)
                    ):
                        cffi_retried_mc = True
                        mc_force_cffi = True
                        continue
                    raise
                except _DownshiftToSingleStream as ds_exc:
                    ds_status = int(getattr(ds_exc, "status_code", 0) or 0)
                    preserve_range = bool(getattr(ds_exc, "preserve_range", True))
                    if_range_mismatch = bool(getattr(ds_exc, "if_range_mismatch", False))
                    single_preserve_range = preserve_range

                    # Remote file changed since pause (If-Range returned 200 OK or mismatched Content-Range total):
                    # unlink stale part BEFORE clearing DB; if the same total repeats >= 2 times, drop directly to
                    # single-stream with preserve_range=False instead of stepping down N -> N/2 -> ... -> 1.
                    if if_range_mismatch:
                        new_total = int(getattr(ds_exc, "new_total_bytes", 0) or 0)
                        new_etag = str(getattr(ds_exc, "new_etag", "") or "")
                        new_lm = str(getattr(ds_exc, "new_last_modified", "") or "")
                        if new_total == last_if_range_total:
                            same_total_if_range_count += 1
                        else:
                            last_if_range_total = new_total
                            same_total_if_range_count = 1
                        _safe_unlink(mc_part)  # propagate OSError: never clear chunks over a stale preallocated part
                        part_removed = not os.path.exists(_win_long_fs_path(mc_part))
                        if_range_restarts += 1
                        same_total_exhausted = same_total_if_range_count >= 2 or if_range_restarts >= 2
                        with self._lock:
                            it = self._items.get(download_id)
                            if it:
                                it.chunks = []
                                it.downloaded_bytes = 0
                                it.etag = "" if same_total_exhausted else new_etag
                                it.last_modified = "" if same_total_exhausted else new_lm
                                it.total_bytes = new_total if new_total > 0 else 0
                                if same_total_exhausted:
                                    it.supports_range = False
                                self.db.upsert_download(it)
                        if not same_total_exhausted and new_total >= CHUNK_THRESHOLD_BYTES and part_removed:
                            mc_total = new_total
                            _ensure_disk_space(save_dir, mc_total)
                            continue
                        fallback_single = True
                        single_preserve_range = False if same_total_exhausted else ((new_total > 0) and part_removed)
                        break

                    # For Captured URLs, try Chrome-TLS first on 403/503; for non-Captured URLs, refresh expired links first
                    if (
                        quality_label == "Captured"
                        and ds_status in (403, 503)
                        and not cffi_retried_mc
                        and has_curl_cffi()
                        and not self._should_use_cffi_tls(orig_url, mc_url, host_key)
                    ):
                        cffi_retried_mc = True
                        mc_force_cffi = True
                        continue

                    # If 403/410 came from an expired temporary host URL, refresh once without stepping down or poisoning host caps
                    if ds_status in (403, 410) and not url_refreshed_mc:
                        refreshed_pair = _refresh_expired_host_url()
                        if refreshed_pair:
                            mc_url, mc_headers = refreshed_pair
                            url_refreshed_mc = True
                            continue

                    if (
                        ds_status in (403, 503)
                        and not cffi_retried_mc
                        and has_curl_cffi()
                        and not self._should_use_cffi_tls(orig_url, mc_url, host_key)
                    ):
                        cffi_retried_mc = True
                        mc_force_cffi = True
                        continue
                    if ds_status == 410:
                        raise _PermanentHttpError("HTTP 410 Gone while downloading")

                    # Preserve any contiguous completed prefix from chunk 0 so stepped-down or single-stream resumes cleanly
                    keep_prefix = 0
                    existing_chunks_valid = False
                    has_non_prefix_progress = False
                    with self._lock:
                        it = self._items.get(download_id)
                        if it and preserve_range and it.chunks and _fs_exists(mc_part):
                            try:
                                part_sz_now = _fs_stat(mc_part).st_size
                            except OSError:
                                part_sz_now = -1
                            existing_chunks_valid = self._chunks_valid_for_file(it.chunks, mc_total, part_sz_now)
                            sorted_ch = sorted(it.chunks, key=lambda c: c.get("start", 0))
                            for ch in sorted_ch:
                                if ch.get("start", 0) != keep_prefix:
                                    break
                                cur = max(ch.get("start", 0), int(ch.get("current", 0)))
                                keep_prefix = cur
                                if cur <= int(ch.get("end", -1)):
                                    break
                            has_non_prefix_progress = any(
                                int(ch.get("current", 0)) > int(ch.get("start", 0))
                                and int(ch.get("start", 0)) >= keep_prefix
                                for ch in sorted_ch
                            )

                    cap_keys = (host_key, (urlparse(mc_url).hostname or "").lower())
                    if ds_status == 403 and keep_prefix == 0 and not has_non_prefix_progress:
                        # Zero workers got 206 on HTTP 403: drop straight to single-stream instead of wasting
                        # 8->4->2->1 stepdowns and do not poison host caps before single-stream confirms 200 OK.
                        next_chunks = 1
                    else:
                        next_chunks = max(1, cur_chunks // 2) if preserve_range else 1
                        self._record_runtime_host_cap(cap_keys, next_chunks)

                    if preserve_range and next_chunks > 1 and existing_chunks_valid and has_non_prefix_progress:
                        # Keep existing preallocated multi/bisected chunks intact when non-contiguous upper chunks hold data
                        cur_chunks = next_chunks
                        self._sleep_interruptible(0.35, should_stop)
                        if cancel_ev.is_set():
                            raise _DownloadCancelled()
                        if pause_ev.is_set() or self._stop_manager.is_set():
                            raise _DownloadPaused()
                        continue

                    remaining_bytes = max(0, mc_total - keep_prefix)
                    if preserve_range and next_chunks > 1 and remaining_bytes >= CHUNK_THRESHOLD_BYTES:
                        # Partition the remaining [keep_prefix, mc_total - 1] evenly across all `next_chunks` workers
                        new_chunks: list[dict[str, int]] = []
                        step = remaining_bytes // next_chunks
                        for idx in range(next_chunks):
                            c_start = 0 if idx == 0 else (keep_prefix + idx * step)
                            c_end = (mc_total - 1) if idx == next_chunks - 1 else (keep_prefix + (idx + 1) * step - 1)
                            c_cur = keep_prefix if idx == 0 else c_start
                            new_chunks.append({"id": idx, "start": c_start, "end": c_end, "current": c_cur})
                        with self._lock:
                            it = self._items.get(download_id)
                            if it:
                                it.chunks = new_chunks
                                it.downloaded_bytes = keep_prefix
                                self.db.upsert_download(it)
                        self._emit_update(force=True)
                        cur_chunks = next_chunks
                        self._sleep_interruptible(0.35, should_stop)
                        if cancel_ev.is_set():
                            raise _DownloadCancelled()
                        if pause_ev.is_set() or self._stop_manager.is_set():
                            raise _DownloadPaused()
                        continue

                    if keep_prefix > 0 and _fs_exists(mc_part):
                        try:
                            keep_prefix = min(keep_prefix, _fs_stat(mc_part).st_size)
                            if keep_prefix > 0:
                                os.truncate(_win_long_fs_path(mc_part), keep_prefix)
                        except OSError:
                            keep_prefix = 0
                    if keep_prefix == 0:
                        _safe_unlink(mc_part)  # propagate OSError instead of clearing chunks over a preallocated part
                    with self._lock:
                        it = self._items.get(download_id)
                        if it:
                            it.chunks = []
                            it.downloaded_bytes = keep_prefix
                            if not preserve_range:
                                it.supports_range = False
                                it.etag = ""
                                it.last_modified = ""
                            self.db.upsert_download(it)
                    fallback_single = True
                    break

            if fallback_single:
                self._run_single_stream_http(
                    download_id,
                    mc_url,
                    mc_headers,
                    mc_part,
                    single_preserve_range,
                    pause_ev,
                    cancel_ev,
                    should_stop,
                    host_key=host_key,
                    cookies=cookie_jar,
                    expect_file=expect_file,
                    refresh_url_cb=_refresh_expired_host_url,
                    prefer_cffi_first=(mc_force_cffi or quality_label == "Captured"),
                    proxy_url=proxy_url,
                    local_address=local_address,
                )

        http_ok = False
        try:
            if use_multi_chunk:
                _execute_multi_chunk_with_stepdown(url, extra_headers, part_path, total_bytes, eff_chunks, supports_range)
            elif use_stream_first:
                handoff = self._run_stream_first_dynamic_http(
                    download_id,
                    orig_url,
                    url,
                    extra_headers,
                    save_dir,
                    part_path,
                    eff_chunks,
                    pause_ev,
                    cancel_ev,
                    should_stop,
                    host_key=host_key,
                    cookies=cookie_jar,
                    expect_file=expect_file,
                    refresh_url_cb=_refresh_expired_host_url,
                    prefer_cffi_first=(quality_label == "Captured"),
                    proxy_url=proxy_url,
                    local_address=local_address,
                )
                if handoff is not None:
                    mode = handoff[0]
                    if mode == "multi_chunk":
                        _, h_url, h_headers, h_part, h_total, h_chunks = handoff
                        _execute_multi_chunk_with_stepdown(h_url, h_headers, h_part, h_total, h_chunks, True)
                    elif mode == "single_stream":
                        _, h_url, h_headers, h_part, h_supports_range = handoff
                        self._run_single_stream_http(
                            download_id,
                            h_url,
                            h_headers,
                            h_part,
                            h_supports_range,
                            pause_ev,
                            cancel_ev,
                            should_stop,
                            host_key=host_key,
                            cookies=cookie_jar,
                            expect_file=expect_file,
                            refresh_url_cb=_refresh_expired_host_url,
                            prefer_cffi_first=(quality_label == "Captured"),
                            proxy_url=proxy_url,
                            local_address=local_address,
                        )
            else:
                self._run_single_stream_http(
                    download_id,
                    url,
                    extra_headers,
                    part_path,
                    supports_range,
                    pause_ev,
                    cancel_ev,
                    should_stop,
                    host_key=host_key,
                    cookies=cookie_jar,
                    expect_file=expect_file,
                    refresh_url_cb=_refresh_expired_host_url,
                    prefer_cffi_first=(quality_label == "Captured"),
                    proxy_url=proxy_url,
                    local_address=local_address,
                )
            http_ok = True
        finally:
            if not http_ok or should_stop():
                cand_parts: list[Path] = [part_path]
                with self._lock:
                    it_chk = self._items.get(download_id)
                    has_mc = bool(it_chk and it_chk.chunks)
                    act_p = self._active_part_paths.get(download_id)
                    if act_p is not None and act_p not in cand_parts:
                        cand_parts.append(act_p)
                    if it_chk is not None:
                        lat_p = Path(it_chk.save_dir) / f"{it_chk.filename}.aetherpart"
                        if lat_p not in cand_parts:
                            cand_parts.append(lat_p)
                if not has_mc:
                    for cp in cand_parts:
                        if _fs_exists(cp):
                            try:
                                if _fs_stat(cp).st_size == 0:
                                    _safe_unlink(cp)
                            except OSError:
                                pass

        if cancel_ev.is_set():
            raise _DownloadCancelled()
        if pause_ev.is_set() or self._stop_manager.is_set():
            raise _DownloadPaused()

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

    def mark_cffi_tls_host(self, *urls_or_hosts: str, ttl: float = 1800.0) -> None:
        """Remember hosts/origins that require Chrome-TLS impersonation (`curl_cffi`) for native multi-chunk."""
        now = time.monotonic()
        exp = now + max(30.0, float(ttl))
        with self._lock:
            table = getattr(self, "_cffi_tls_hosts", None)
            if not isinstance(table, dict):
                table = {}
                self._cffi_tls_hosts = table
            if len(table) >= 128:
                expired = [k for k, v in table.items() if v <= now]
                for k in expired:
                    table.pop(k, None)
                if len(table) >= 128:
                    table.pop(next(iter(table)), None)
            for raw in urls_or_hosts:
                s = (raw or "").strip().lower()
                if not s:
                    continue
                key = (urlparse(s).hostname or "").lower() if "://" in s else s
                if key:
                    table[key] = exp

    def _should_use_cffi_tls(self, *urls_or_hosts: str) -> bool:
        """Return True if any given host/URL was recently marked as requiring Chrome-TLS impersonation."""
        now = time.monotonic()
        with self._lock:
            table = getattr(self, "_cffi_tls_hosts", None)
            if not isinstance(table, dict) or not table:
                return False
            for raw in urls_or_hosts:
                s = (raw or "").strip().lower()
                if not s:
                    continue
                key = (urlparse(s).hostname or "").lower() if "://" in s else s
                if not key:
                    continue
                exp = table.get(key)
                if exp is not None:
                    if exp > now:
                        return True
                    table.pop(key, None)
        return False

    def _record_runtime_host_cap(
        self,
        keys: tuple[str, ...],
        max_chunks: int,
        ttl: float = HOST_CAP_TTL_SECONDS,
    ) -> None:
        cap = max(1, int(max_chunks))
        now = time.monotonic()
        exp = now + max(1.0, float(ttl))
        with self._lock:
            for raw in keys:
                k = (raw or "").strip().lower()
                if not k:
                    continue
                prev = self._host_chunk_caps.get(k)
                eff_cap = min(prev[0], cap) if (prev is not None and prev[1] > now) else cap
                self._host_chunk_caps[k] = (eff_cap, exp)
                set_at_map = getattr(self, "_host_cap_set_at", None)
                if isinstance(set_at_map, dict):
                    set_at_map[k] = now
                if eff_cap <= 1:
                    self._single_conn_hosts.add(k)
                else:
                    self._single_conn_hosts.discard(k)

    def _record_runtime_host_clean(self, keys: tuple[str, ...]) -> None:
        """AIMD upward recovery: after a clean transfer with zero 429/503 caps, relax older temporary host caps by +2."""
        now = time.monotonic()
        set_at_map = getattr(self, "_host_cap_set_at", None)
        with self._lock:
            for raw in keys:
                k = (raw or "").strip().lower()
                if not k:
                    continue
                prev = self._host_chunk_caps.get(k)
                if prev is None:
                    continue
                cap, exp = prev
                if exp <= now:
                    self._host_chunk_caps.pop(k, None)
                    if isinstance(set_at_map, dict):
                        set_at_map.pop(k, None)
                    self._single_conn_hosts.discard(k)
                    continue
                # Never immediately undo a cap that was just recorded by this transfer's step-down
                if isinstance(set_at_map, dict) and (now - set_at_map.get(k, 0.0)) < 15.0:
                    continue
                new_cap = cap + 2
                if new_cap >= MAX_CHUNKS_PER_DOWNLOAD:
                    self._host_chunk_caps.pop(k, None)
                    if isinstance(set_at_map, dict):
                        set_at_map.pop(k, None)
                    self._single_conn_hosts.discard(k)
                else:
                    self._host_chunk_caps[k] = (new_cap, min(exp, now + 300.0))
                    if isinstance(set_at_map, dict):
                        set_at_map[k] = now
                    if new_cap > 1:
                        self._single_conn_hosts.discard(k)

    def _get_runtime_host_cap(self, keys: tuple[str, ...]) -> int | None:
        now = time.monotonic()
        best: int | None = None
        with self._lock:
            for raw in keys:
                k = (raw or "").strip().lower()
                if not k:
                    continue
                entry = self._host_chunk_caps.get(k)
                if entry is not None:
                    cap, exp = entry
                    if exp <= now:
                        self._host_chunk_caps.pop(k, None)
                        self._single_conn_hosts.discard(k)
                    else:
                        best = cap if best is None else min(best, cap)
                elif k in self._single_conn_hosts:
                    best = 1
        return best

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
        clamped_desired = max(1, min(MAX_CHUNKS_PER_DOWNLOAD, int(desired_chunks or 1)))
        if clamped_desired <= 1:
            return 1
        if quality_label == "Debrid Direct":
            return clamped_desired
        low_res = (resolved_url or "").lower()
        if any(hint in low_res for hint in DEBRID_CDN_HINTS):
            return clamped_desired

        hk = (host_key or "").lower()
        doms = tuple(
            d
            for d in (
                (urlparse(orig_url or "").hostname or "").lower(),
                (urlparse(resolved_url or "").hostname or "").lower(),
            )
            if d
        )
        runtime_cap = self._get_runtime_host_cap((hk, *doms))
        cap = clamped_desired if runtime_cap is None else min(clamped_desired, runtime_cap)
        return max(1, cap)

    def _sleep_interruptible(self, seconds: float, should_stop: Callable[[], bool]) -> None:
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if should_stop():
                return
            time.sleep(0.08)

    @staticmethod
    def _chunks_valid_for_file(chunks: list[dict[str, int]], total_bytes: int, file_size: int) -> bool:
        if not chunks or total_bytes <= 0 or file_size != total_bytes:
            return False
        ordered = sorted(chunks, key=lambda c: int(c.get("start", -1)))
        expected = 0
        for ch in ordered:
            start = int(ch.get("start", -1))
            end = int(ch.get("end", -1))
            cur = int(ch.get("current", -1))
            if start != expected or end < start or not (start <= cur <= end + 1):
                return False
            expected = end + 1
        return expected == total_bytes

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
        meter = SpeedMeter()
        last_persist = time.monotonic()
        last_ui_tick = 0.0
        last_quota_flush = time.monotonic()
        head_buf = bytearray()
        enc_checked = written_start > 0
        wbuf = bytearray()
        last_flush = time.monotonic()

        def _flush_ss(fp_obj: Any, force_ui: bool = False) -> None:
            nonlocal written, last_flush, last_ui_tick, last_persist, last_quota_flush, enc_checked
            n = len(wbuf)
            if n > 0:
                if not enc_checked:
                    need_h = max(0, 8192 - len(head_buf))
                    if need_h > 0:
                        head_buf.extend(wbuf[:need_h])
                mv = memoryview(wbuf)
                sent = 0
                try:
                    while sent < n:
                        w_n = fp_obj.write(mv[sent:])
                        if not w_n or w_n <= 0:
                            raise OSError("Short file write returned 0 bytes")
                        sent += w_n
                except OSError as io_exc:
                    written += sent
                    if _is_disk_full_error(io_exc):
                        raise _InsufficientDiskSpaceError(
                            "Disk became full while writing download — free up space and retry."
                        ) from io_exc
                    raise
                finally:
                    mv.release()
                    wbuf.clear()
                written += sent
                if not enc_checked and len(head_buf) >= 64:
                    res_enc = self._check_incoming_archive_bytes(
                        download_id, bytes(head_buf), total_bytes=expected_total
                    )
                    if res_enc is not None or len(head_buf) >= 8192:
                        enc_checked = True
            now = time.monotonic()
            last_flush = now
            if n > 0:
                meter.record(n, now)
                if host_key:
                    quota_buf[0] += n
                    if quota_buf[0] >= QUOTA_FLUSH_BYTES or (now - last_quota_flush) >= 5.0:
                        self.quotas.record_transfer(host_key, quota_buf[0])
                        quota_buf[0] = 0
                        last_quota_flush = now
            if not force_ui and (now - last_ui_tick) < 0.1:
                return
            last_ui_tick = now
            bps = meter.sample(now)
            eta = int((expected_total - written) / bps) if (expected_total > written and bps > 1) else 0
            persist_ss: tuple[int, int, float, int] | None = None
            with self._lock:
                self._last_progress_ts[download_id] = now
                it = self._items.get(download_id)
                if it:
                    it.downloaded_bytes = written
                    if expected_total > 0:
                        it.total_bytes = expected_total
                    if it.status == "downloading" and not should_stop():
                        it.speed_bps = bps
                        it.eta_seconds = eta
                        if now - last_persist >= 1.5:
                            last_persist = now
                            persist_ss = (it.total_bytes, written, bps, eta)
            if persist_ss is not None:
                self.db.update_download_progress(
                    download_id,
                    total_bytes=persist_ss[0],
                    downloaded_bytes=persist_ss[1],
                    speed_bps=persist_ss[2],
                    eta_seconds=persist_ss[3],
                )
            self._emit_update()

        with open(_win_long_fs_path(part_path), mode, buffering=0) as fp:
            if expected_total > 0:
                try:
                    _fast_preallocate(fp.fileno(), expected_total, keep_size=True)
                except _InsufficientDiskSpaceError:
                    raise
                except Exception:
                    pass
            try:
                for data in chunk_iter:
                    if not data:
                        continue
                    if should_stop():
                        _flush_ss(fp, force_ui=True)
                        break
                    self._limiter.consume(len(data), should_stop)
                    if should_stop():
                        _flush_ss(fp, force_ui=True)
                        break
                    wbuf.extend(data)
                    if len(wbuf) >= self._limiter.effective_flush_bytes(written + len(wbuf)) or (time.monotonic() - last_flush) >= 0.1:
                        _flush_ss(fp, force_ui=False)
                _flush_ss(fp, force_ui=True)
            finally:
                if wbuf:
                    _flush_ss(fp, force_ui=True)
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
        cd_applied: list[bool],
        cookies: Any = None,
        proxy_url: str | None = None,
        local_address: str | None = None,
    ) -> tuple[bool, Path]:
        clean_local = str(local_address or "").strip()
        norm_cffi_proxy = normalize_proxy_url(proxy_url)
        try:
            import curl_cffi  # type: ignore[import-not-found]
            from curl_cffi import requests as curl_requests  # type: ignore[import-not-found]
        except Exception:
            return False, part_path
        cffi_curl_opts: dict[Any, Any] = {}
        curl_opt_cls = getattr(curl_cffi, "CurlOpt", None)
        if curl_opt_cls is not None:
            for opt_name, opt_val in (
                ("ECH", "grease"),
                ("BUFFERSIZE", 524288),
                ("TCP_NODELAY", 1),
                ("TCP_KEEPALIVE", 1),
                ("TCP_KEEPIDLE", 15),
                ("TCP_KEEPINTVL", 5),
                ("PROTOCOLS_STR", "http,https"),
                ("REDIR_PROTOCOLS_STR", "http,https"),
            ):
                opt_k = getattr(curl_opt_cls, opt_name, None)
                if opt_k is not None:
                    cffi_curl_opts[opt_k] = opt_val
        if clean_local and not norm_cffi_proxy and not is_loopback_url(url):
            ipres_opt = getattr(curl_opt_cls, "IPRESOLVE", None) if curl_opt_cls is not None else None
            if ipres_opt is None:
                return False, part_path
            cffi_curl_opts[ipres_opt] = 2 if ":" in clean_local else 1
        eff_imp = _infer_cffi_impersonate(req_headers.get("User-Agent"))
        # Keep Chrome User-Agent & Sec-CH-UA* consistent so curl_cffi never injects contradicting chrome154 hints
        norm_req_headers = dict(req_headers)
        if eff_imp == "chrome":
            low_rk = {k.lower(): k for k in norm_req_headers}
            ua_k = low_rk.get("user-agent")
            if ua_k and "sec-ch-ua" not in low_rk:
                if norm_req_headers[ua_k] == USER_AGENT:
                    del norm_req_headers[ua_k]
                else:
                    for ck, cv in _derive_chrome_client_hints(norm_req_headers[ua_k]).items():
                        if ck.lower() not in low_rk:
                            norm_req_headers[ck] = cv
        req_headers = norm_req_headers
        cffi_share: Any = None
        curl_share_cls = getattr(curl_cffi, "CurlShare", None)
        if callable(curl_share_cls):
            try:
                cffi_share = curl_share_cls(connect=False, dns=True, ssl_session=True)
            except Exception:
                cffi_share = None
        try:
            sess_kw: dict[str, Any] = {
                "impersonate": eff_imp,
                "trust_env": False,
            }
            if cffi_curl_opts:
                sess_kw["curl_options"] = cffi_curl_opts
            if cffi_share is not None:
                sess_kw["curl_share"] = cffi_share

            def _drop_cffi_share() -> None:
                nonlocal cffi_share
                sess_kw.pop("curl_share", None)
                if cffi_share is not None:
                    try:
                        cffi_share.close()
                    except Exception:
                        pass
                    cffi_share = None

            sess_ctx: Any = None
            while True:
                try:
                    sess_ctx = curl_requests.Session(**sess_kw)
                    break
                except TypeError as sess_te:
                    msg_te = str(sess_te)
                    popped = False
                    for opt_k in ("curl_share", "curl_options", "trust_env"):
                        if opt_k in sess_kw and opt_k in msg_te:
                            if opt_k == "curl_share":
                                _drop_cffi_share()
                            else:
                                sess_kw.pop(opt_k, None)
                            popped = True
                            break
                    if not popped:
                        for opt_k in ("curl_share", "curl_options"):
                            if opt_k in sess_kw:
                                if opt_k == "curl_share":
                                    _drop_cffi_share()
                                else:
                                    sess_kw.pop(opt_k, None)
                                popped = True
                                break
                    if not popped:
                        if "trust_env" in sess_kw:
                            sess_kw.pop("trust_env", None)
                            continue
                        raise
            with sess_ctx as sess:
                req_headers_clean, merged_cffi_jar = merge_cookie_header_into_jar(req_headers, cookies, url)
                eff_jar_src = merged_cffi_jar if merged_cffi_jar is not None else cookies
                if eff_jar_src is not None and eff_jar_src is not cookies:
                    cookies = eff_jar_src
                req_headers = req_headers_clean
                cffi_cookies: Any = None
                if isinstance(cookies, dict):
                    cffi_cookies = cookies
                elif cookies is not None:
                    jar = getattr(cookies, "jar", cookies)
                    now_ts = time.time()
                    set_fn = getattr(getattr(sess, "cookies", None), "set", None)
                    loaded_via_jar = False
                    if callable(set_fn):
                        try:
                            for ck in jar:
                                exp = getattr(ck, "expires", None)
                                if exp is not None and exp < now_ts:
                                    continue
                                is_sec = bool(getattr(ck, "secure", False))
                                dom_val = getattr(ck, "domain", "") or ""
                                path_val = getattr(ck, "path", "/") or "/"
                                try:
                                    # Load Secure cookies into libcurl's jar with secure=True regardless of hop-0 scheme
                                    # so libcurl enforces Secure on HTTP hops and still sends them after http->https redirects.
                                    set_fn(ck.name, ck.value or "", domain=dom_val, path=path_val, secure=is_sec)
                                except TypeError:
                                    if is_sec:
                                        continue
                                    set_fn(ck.name, ck.value or "", domain=dom_val, path=path_val)
                            loaded_via_jar = True
                        except Exception:
                            loaded_via_jar = False
                            clear_fn = getattr(getattr(sess, "cookies", None), "clear", None)
                            if callable(clear_fn):
                                try:
                                    clear_fn()
                                except Exception:
                                    pass
                    if not loaded_via_jar:
                        def _match_jar_for(target_u: str) -> dict[str, str] | None:
                            try:
                                pt = urlparse(target_u)
                                raw_th = (pt.hostname or "").lower()
                                th = _cookie_eff_request_host(raw_th)
                                tp = pt.path or "/"
                                t_https = pt.scheme.lower() == "https"
                                m_ck: dict[str, str] = {}
                                for ck in jar:
                                    exp = getattr(ck, "expires", None)
                                    if exp is not None and exp < now_ts:
                                        continue
                                    if getattr(ck, "secure", False) and not t_https:
                                        continue
                                    raw_dom = (getattr(ck, "domain", "") or "").lower()
                                    cdom = raw_dom.lstrip(".")
                                    if not cdom:
                                        continue
                                    is_sub = raw_dom.startswith(".") or bool(getattr(ck, "domain_initial_dot", False))
                                    if is_sub:
                                        if th != cdom and not th.endswith("." + cdom):
                                            continue
                                    else:
                                        if th != cdom and (not raw_th or raw_th != cdom):
                                            continue
                                    cpath = getattr(ck, "path", "/") or "/"
                                    if cpath != "/" and not (tp == cpath or tp.startswith(cpath.rstrip("/") + "/")):
                                        continue
                                    m_ck[ck.name] = ck.value or ""
                                return m_ck or None
                            except Exception:
                                return None

                        cffi_cookies = _match_jar_for(url)
                else:
                    loaded_via_jar = False
                # Native tuple timeout=(10, 30) on stream=True maps to CONNECTTIMEOUT_MS + LOW_SPEED_LIMIT/TIME (no hard wall-clock cap!)
                get_kwargs: dict[str, Any] = {
                    "headers": req_headers,
                    "stream": True,
                    "timeout": (10.0, 30.0),
                    "accept_encoding": None,
                    "stream_buffer_chunks": 256,
                }
                if clean_local and not norm_cffi_proxy and not is_loopback_url(url) and clean_local not in ("0.0.0.0", "::"):
                    get_kwargs["interface"] = clean_local
                if cffi_cookies:
                    get_kwargs["cookies"] = cffi_cookies
                if norm_cffi_proxy and not is_loopback_url(url):
                    get_kwargs["proxies"] = {"http": norm_cffi_proxy, "https": norm_cffi_proxy}
                else:
                    # Direct mode must ignore stale HTTP_PROXY/HTTPS_PROXY env vars (consistent with httpx trust_env=False)
                    get_kwargs["proxies"] = {"http": None, "https": None}

                def _close_quiet(r: Any) -> None:
                    close_r = getattr(r, "close", None)
                    if callable(close_r):
                        try:
                            close_r()
                        except Exception:
                            pass

                def _cffi_call_once(target_u: str, kw: dict[str, Any], *, remote_origin: bool = False) -> Any:
                    try:
                        return sess.get(target_u, **kw)
                    except TypeError as cffi_te:
                        msg = str(cffi_te)
                        kw_fb = dict(kw)
                        changed = False
                        # Never drop allow_redirects=False when remote_origin is True (enforces hop-by-hop SSRF checks)
                        poppable = (
                            ("stream_buffer_chunks", "accept_encoding")
                            if remote_origin
                            else ("allow_redirects", "stream_buffer_chunks", "accept_encoding")
                        )
                        for opt_kw in poppable:
                            if opt_kw in kw_fb and opt_kw in msg:
                                kw_fb.pop(opt_kw, None)
                                changed = True
                                break
                        if changed:
                            return _cffi_call_once(target_u, kw_fb, remote_origin=remote_origin)
                        return None

                def _cffi_get() -> Any:
                    """Issue curl_cffi GET, validating every redirect hop BEFORE connecting to block remote -> loopback SSRF."""
                    cur_u = url
                    cur_hdrs = dict(get_kwargs.get("headers") or {})
                    remote_origin = not is_internal_url(url)
                    for _hop in range(11):
                        hop_kw = dict(get_kwargs)
                        hop_kw["headers"] = cur_hdrs
                        if _hop > 0:
                            if not loaded_via_jar and cookies is not None and not isinstance(cookies, dict):
                                hop_ck = _match_jar_for(cur_u)
                                if hop_ck:
                                    hop_kw["cookies"] = hop_ck
                                else:
                                    hop_kw.pop("cookies", None)
                            elif isinstance(cookies, dict) and _url_origin_tuple(cur_u) != _url_origin_tuple(url):
                                hop_kw.pop("cookies", None)
                        if remote_origin:
                            hop_kw["allow_redirects"] = False
                        r = _cffi_call_once(cur_u, hop_kw, remote_origin=remote_origin)
                        if r is None:
                            return None
                        final_u = str(getattr(r, "url", "") or "")
                        if remote_origin and final_u and is_internal_url(final_u):
                            _close_quiet(r)
                            raise _PermanentHttpError("Blocked redirect from a remote URL to a loopback or internal network address")
                        sc = int(getattr(r, "status_code", 0) or 0)
                        raw_rh = getattr(r, "headers", None) or {}
                        try:
                            loc = httpx.Headers(list(raw_rh.items())).get("location") or ""
                        except Exception:
                            loc = raw_rh.get("location") or raw_rh.get("Location") or ""
                        if remote_origin and sc in (301, 302, 303, 307, 308) and loc:
                            next_u = urljoin(cur_u, str(loc).strip())
                            _close_quiet(r)
                            if urlparse(next_u).scheme.lower() not in ("http", "https"):
                                raise _PermanentHttpError("Blocked redirect to unsupported URL scheme")
                            if is_internal_url(next_u):
                                raise _PermanentHttpError("Blocked redirect from a remote URL to a loopback or internal network address")
                            if _url_origin_tuple(next_u) != _url_origin_tuple(cur_u):
                                cur_hdrs = {
                                    k: v for k, v in cur_hdrs.items() if k.lower() not in ("authorization", "cookie")
                                }
                            cur_u = next_u
                            continue
                        return r
                    return None

                def _cffi_range_verdict(r: Any, cur_existing: int, known_total: int = 0) -> tuple[bool, bool]:
                    """Return `(acceptable, append_mode)`; reject a 206 whose Content-Range mismatches offset or total."""
                    if getattr(r, "status_code", 0) != 206:
                        return True, False
                    cr_hdr = r.headers.get("content-range") or ""
                    m_cr0 = re.match(r"bytes\s+(\d+)-[^/]*(?:/(\d+|\*))?", cr_hdr, re.IGNORECASE)
                    cr_start = int(m_cr0.group(1)) if m_cr0 else None
                    cr_tot = int(m_cr0.group(2)) if (m_cr0 and m_cr0.group(2) and m_cr0.group(2).isdigit()) else 0
                    if cr_tot > 0 and known_total > 0 and cr_tot != known_total:
                        return False, False
                    if cur_existing > 0:
                        return (cr_start == cur_existing), (cr_start == cur_existing)
                    return (cr_start in (None, 0)), False

                with self._lock:
                    _it_kt = self._items.get(download_id)
                    cffi_known_total = int(_it_kt.total_bytes) if _it_kt else 0
                resp = _cffi_get()
                if resp is None:
                    return False, part_path
                range_ok, append_mode = _cffi_range_verdict(resp, existing, cffi_known_total)
                if not range_ok:
                    # Mismatched/missing 206 Content-Range on resume: never write a shifted slice at offset 0 —
                    # reset and retry once without Range.
                    _close_quiet(resp)
                    if existing <= 0:
                        return False, part_path
                    req_headers = {k: v for k, v in req_headers.items() if k.lower() not in ("range", "if-range")}
                    get_kwargs["headers"] = req_headers
                    existing = 0
                    resp = _cffi_get()
                    if resp is None:
                        return False, part_path
                    range_ok, append_mode = _cffi_range_verdict(resp, 0, cffi_known_total)
                    if not range_ok:
                        _close_quiet(resp)
                        return False, part_path
                stream_started = False
                try:
                    if resp.status_code == 509:
                        wait_s, exact_hdr = parse_retry_after_header(dict(resp.headers))
                        fb_host = host_key or (urlparse(url).hostname or "").lower() or "http"
                        raise _QuotaCooldownError(
                            wait_s, fb_host, "Host quota / rate limit reached (HTTP 509)", exact=exact_hdr
                        )
                    if resp.status_code == 429:
                        if self._has_preintercept_verdict(download_id):
                            raise _PermanentHttpError("HTTP 429 slot busy during pre-intercept")
                        wait_s, exact_hdr = parse_retry_after_header(dict(resp.headers))
                        fb_host = host_key or (urlparse(url).hostname or "").lower() or "http"
                        raise _QuotaCooldownError(
                            wait_s if exact_hdr else 300,
                            fb_host,
                            "Host rate limit reached (HTTP 429)",
                            exact=exact_hdr,
                        )
                    if resp.status_code >= 400:
                        return False, part_path
                    if expect_file:
                        ctype = (resp.headers.get("content-type") or "").lower()
                        cdisp = (resp.headers.get("content-disposition") or "").lower()
                        if "text/html" in ctype and "attachment" not in cdisp:
                            return False, part_path
                    self._signal_preintercept_verdict(download_id, True, "ok")
                    stream_started = True
                    written = existing if append_mode else 0
                    clen_raw = resp.headers.get("content-length") or ""
                    stream_len = int(clen_raw) if str(clen_raw).isdigit() else 0
                    # Unlink stale .aetherpart BEFORE updating validators/DB/Content-Disposition/disk check on 200 OK restart
                    had_stale_part = (not append_mode) and os.path.exists(_win_long_fs_path(part_path))
                    if had_stale_part:
                        _safe_unlink(part_path)  # propagate OSError so DB validators are never reset over a stale file
                    resp_etag = (resp.headers.get("etag") or "").strip()
                    resp_lm = (resp.headers.get("last-modified") or "").strip()
                    ar_ok = "bytes" in (resp.headers.get("accept-ranges") or "").lower() or resp.status_code == 206
                    with self._lock:
                        it = self._items.get(download_id)
                        if it:
                            if ar_ok and not it.supports_range:
                                it.supports_range = True
                            if not append_mode and (existing > 0 or had_stale_part):
                                it.downloaded_bytes = 0
                                it.total_bytes = stream_len
                                it.etag = resp_etag if (resp_etag and not resp_etag.startswith("W/")) else ""
                                it.last_modified = resp_lm
                                self.db.upsert_download(it)
                            else:
                                if resp_etag and not resp_etag.startswith("W/"):
                                    it.etag = resp_etag
                                if resp_lm:
                                    it.last_modified = resp_lm
                    raw_cd = resp.headers.get("content-disposition") or ""
                    if not append_mode and raw_cd and not cd_applied[0]:
                        cd_name = parse_content_disposition(raw_cd)
                        if cd_name:
                            cd_applied[0] = True
                            with self._lock:
                                it = self._items.get(download_id)
                                if it and it.filename != cd_name:
                                    reserved = self._reserved_filenames(part_path.parent, download_id)
                                    it.filename = _unique_target_path(part_path.parent, cd_name, reserved=reserved).name
                                    it.category = infer_category(it.filename)
                                    part_path = Path(f"{part_path.parent / it.filename}.aetherpart")
                                    self._active_part_paths[download_id] = part_path
                                    self.db.upsert_download(it)
                    expected_total = (written + stream_len) if (append_mode and stream_len > 0) else stream_len
                    if expected_total > 0:
                        _ensure_disk_space(part_path.parent, expected_total, already_allocated=written)
                    def _iter_cffi_sliced() -> Iterator[bytes]:
                        for raw_c in resp.iter_content():
                            if not raw_c:
                                continue
                            if should_stop():
                                return
                            rate_bps = self._limiter._rate_bps
                            if rate_bps > 0:
                                piece_cap = max(16384, min(HTTP_SLICE_THROTTLED, rate_bps // 4))
                                if len(raw_c) > piece_cap:
                                    for off in range(0, len(raw_c), piece_cap):
                                        if should_stop():
                                            return
                                        yield raw_c[off : off + piece_cap]
                                    continue
                            yield raw_c

                    final_written = self._consume_single_stream_chunks(
                        download_id,
                        _iter_cffi_sliced(),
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
                            f"Incomplete curl_cffi stream ({final_written} / {expected_total} bytes received)"
                        )
                    return True, part_path
                finally:
                    close_fn = getattr(resp, "close", None)
                    if callable(close_fn):
                        try:
                            close_fn()
                        except Exception:
                            pass
        except (_InsufficientDiskSpaceError, _DownloadCancelled, _DownloadPaused, _PermanentHttpError, _QuotaCooldownError):
            raise
        except Exception as exc:
            if locals().get("stream_started"):
                if should_stop():
                    return True, part_path
                if isinstance(exc, (RuntimeError, OSError)):
                    raise
                raise RuntimeError(f"curl_cffi stream interrupted: {exc}") from exc
            return False, part_path
        finally:
            if cffi_share is not None:
                try:
                    cffi_share.close()
                except Exception:
                    pass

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
        refresh_url_cb: Callable[[], tuple[str, dict[str, str]] | None] | None = None,
        prefer_cffi_first: bool = False,
        proxy_url: str | None = None,
        local_address: str | None = None,
    ) -> None:
        _fs_mkdir(part_path.parent, parents=True, exist_ok=True)
        attempt = 0
        burst_429_retries = 0
        url_refreshed = False
        force_no_range = False
        # Honor a caller-passed supports_range=False when a pre-existing part file is already on disk
        # (e.g. stale/zero-filled preallocated part after a failed downgrade): never let persisted
        # `it.supports_range` re-enable a Range resume on that stale file until a fresh response restarts it.
        # When no part file existed on entry, bytes written during this run (e.g. curl_cffi fallback) are fresh.
        caller_no_range = (not supports_range) and os.path.exists(_win_long_fs_path(part_path))
        range_resets = 0
        cd_applied = [False]
        _part_long = _win_long_fs_path(part_path)
        initial_existing = os.stat(_part_long).st_size if (os.path.exists(_part_long) and supports_range) else 0
        fallback_host = host_key or (urlparse(url).hostname or "").lower() or "http"
        _init_h, eff_cookies = merge_cookie_header_into_jar(
            self._http_headers(url, extra_headers), cookies, url
        )
        cffi_stream_mocked = hasattr(getattr(self, "_try_curl_cffi_stream", None), "_mock_name")
        http_client_mocked = _is_http_client_mocked()
        eff_cffi_imp = _infer_cffi_impersonate((extra_headers or {}).get("User-Agent"))
        use_cffi_single = bool(
            has_curl_cffi()
            and not cffi_stream_mocked
            and not http_client_mocked
            and (
                self._should_use_cffi_tls(url, host_key)
                or (prefer_cffi_first and not is_loopback_url(url))
            )
        )
        single_conn_timeout = 5.0 if self._has_preintercept_verdict(download_id) else 10.0
        _single_cli_ctx = (
            make_cffi_http_client(
                proxy_url=proxy_url,
                local_address=local_address,
                target_url=url,
                follow_redirects=True,
                timeout=httpx.Timeout(30.0, connect=single_conn_timeout),
                cookies=eff_cookies,
                impersonate=eff_cffi_imp,
            )
            if use_cffi_single
            else make_http_client(
                proxy_url=proxy_url,
                local_address=local_address,
                target_url=url,
                follow_redirects=True,
                timeout=httpx.Timeout(30.0, connect=single_conn_timeout),
                cookies=eff_cookies,
            )
        )
        with _single_cli_ctx as client:
            while True:
                if cancel_ev.is_set():
                    raise _DownloadCancelled()
                if pause_ev.is_set() or self._stop_manager.is_set():
                    raise _DownloadPaused()

                with self._lock:
                    part_path = self._active_part_paths.get(download_id) or part_path
                    it_meta = self._items.get(download_id)
                    known_total = it_meta.total_bytes if it_meta else 0
                    if_range_val = (it_meta.etag or it_meta.last_modified) if it_meta else ""
                    has_chunks_meta = bool(it_meta and it_meta.chunks)
                    if it_meta and it_meta.supports_range and not caller_no_range:
                        supports_range = True
                _cur_part_long = _win_long_fs_path(part_path)
                existing = (
                    0
                    if (force_no_range or caller_no_range)
                    else (os.stat(_cur_part_long).st_size if (os.path.exists(_cur_part_long) and supports_range and not has_chunks_meta) else 0)
                )
                if known_total > 0 and existing == known_total and not has_chunks_meta:
                    break
                if known_total > 0 and existing > known_total:
                    existing = 0

                req_headers = self._http_headers(url, extra_headers)
                if existing > 0:
                    req_headers["Range"] = f"bytes={existing}-"
                    if if_range_val:
                        req_headers["If-Range"] = if_range_val
                req_headers_no_ck, cur_cookies = merge_cookie_header_into_jar(req_headers, cookies, url)
                if cur_cookies is not None and cur_cookies is not eff_cookies:
                    try:
                        client.cookies.update(cur_cookies)
                    except Exception:
                        pass

                quota_buf = [0]

                try:
                    with client.stream("GET", url, headers=req_headers_no_ck) as resp:
                        apply_stream_tcp_nodelay(resp, stop_check=should_stop)
                        if resp.status_code == 416 and existing > 0:
                            cr416 = resp.headers.get("content-range") or ""
                            tot416 = int(cr416.rsplit("/", 1)[-1].strip()) if ("/" in cr416 and cr416.rsplit("/", 1)[-1].strip().isdigit()) else known_total
                            if tot416 > 0 and existing == tot416:
                                break
                            if tot416 > 0 and existing > tot416:
                                range_resets += 1
                                if range_resets > 3:
                                    raise RuntimeError("Server repeatedly rejected the resume range (HTTP 416)")
                                try:
                                    _safe_unlink(part_path)
                                except OSError:
                                    force_no_range = True  # restart without Range ("wb" truncates) instead of looping
                                with self._lock:
                                    it_r = self._items.get(download_id)
                                    if it_r:
                                        it_r.downloaded_bytes = 0
                                        it_r.total_bytes = tot416
                                        it_r.etag = ""
                                        it_r.last_modified = ""
                                        self.db.upsert_download(it_r)
                                continue
                        if resp.status_code == 509:
                            hdrs = dict(resp.headers)
                            wait_s, exact_hdr = parse_retry_after_header(hdrs)
                            raise _QuotaCooldownError(
                                wait_s,
                                fallback_host,
                                f"Host quota / rate limit reached (HTTP {resp.status_code})",
                                exact=exact_hdr,
                            )
                        if resp.status_code == 429:
                            if self._has_preintercept_verdict(download_id):
                                raise _PermanentHttpError("HTTP 429 slot busy during pre-intercept")
                            hdrs = dict(resp.headers)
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
                        if resp.status_code in (403, 503) and prefer_cffi_first and not use_cffi_single:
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
                                cd_applied,
                                cookies=cookies,
                                proxy_url=proxy_url,
                                local_address=local_address,
                            )
                            if cffi_ok:
                                self.mark_cffi_tls_host(url, host_key)
                                break
                        # Refresh expired URLs & try curl_cffi TLS impersonation BEFORE ever wiping partial progress!
                        if (
                            resp.status_code in (403, 410)
                            and not url_refreshed
                            and refresh_url_cb is not None
                            and not self._has_preintercept_verdict(download_id)
                        ):
                            refreshed_pair = refresh_url_cb()
                            if refreshed_pair:
                                url, extra_headers = refreshed_pair
                                url_refreshed = True
                                continue
                        if resp.status_code in (403, 503) and not prefer_cffi_first and not use_cffi_single:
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
                                cd_applied,
                                cookies=cookies,
                                proxy_url=proxy_url,
                                local_address=local_address,
                            )
                            if cffi_ok:
                                self.mark_cffi_tls_host(url, host_key)
                                break
                        # If a host rejects a Range resume with 403/416 (or repeatedly rejects Range with 503 after
                        # transient retries), probe once without Range BEFORE touching .aetherpart or SQLite (so
                        # transient 503 blips or expired-URL 403 never wipe partial progress!).
                        if (
                            existing > 0
                            and "Range" in req_headers
                            and not force_no_range
                            and not should_stop()
                            and (resp.status_code in (403, 416) or (resp.status_code == 503 and attempt >= 2))
                        ):
                            force_no_range = True
                            continue
                        if resp.status_code == 407 and proxy_url:
                            raise httpx.ProxyError("HTTP 407 Proxy Authentication Required")
                        if resp.status_code in (400, 401, 403, 404, 410, 451):
                            raise _PermanentHttpError(f"HTTP {resp.status_code} while downloading")
                        if resp.status_code >= 400:
                            if resp.status_code == 503 and self._has_preintercept_verdict(download_id):
                                raise _PermanentHttpError("HTTP 503 slot busy during pre-intercept")
                            raise RuntimeError(f"HTTP {resp.status_code} while downloading")
                        raw_cdisp = resp.headers.get("content-disposition") or ""
                        if expect_file:
                            ctype = (resp.headers.get("content-type") or "").lower()
                            cdisp_low = raw_cdisp.lower()
                            if "text/html" in ctype and "attachment" not in cdisp_low:
                                if not use_cffi_single and has_curl_cffi():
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
                                        cd_applied,
                                        cookies=cookies,
                                        proxy_url=proxy_url,
                                        local_address=local_address,
                                    )
                                    if cffi_ok:
                                        self.mark_cffi_tls_host(url, host_key)
                                        break
                                snippet_s = ""
                                try:
                                    raw_s = bytearray()
                                    for _ch_s in resp.iter_bytes():
                                        if _ch_s:
                                            raw_s.extend(_ch_s[: max(0, 1024 - len(raw_s))])
                                            if len(raw_s) >= 1024:
                                                break
                                    if raw_s:
                                        _ts = re.sub(r"<[^>]+>", " ", raw_s.decode("utf-8", errors="ignore"))
                                        _ts = re.sub(r"\s+", " ", _ts).strip()
                                        if _ts:
                                            snippet_s = f" [{_ts[:120]}]"
                                except Exception:
                                    pass
                                raise _HtmlResponseError(
                                    f"Host returned a webpage instead of the file (login, quota, or verification gate) — click 'Verify in App' to download.{snippet_s}"
                                )
                        self._signal_preintercept_verdict(download_id, True, "ok")
                        append_mode = False
                        cr_mismatch_total = 0
                        if resp.status_code == 206 and existing > 0:
                            cr = resp.headers.get("content-range") or ""
                            m_cr = re.match(r"bytes\s+(\d+)-[^/]*(?:/(\d+|\*))?", cr, re.IGNORECASE)
                            if m_cr:
                                cr_tot = int(m_cr.group(2)) if (m_cr.group(2) and m_cr.group(2).isdigit()) else 0
                                if cr_tot > 0 and known_total > 0 and cr_tot != known_total:
                                    cr_mismatch_total = cr_tot
                                elif int(m_cr.group(1)) == existing:
                                    append_mode = True
                            if not append_mode:
                                range_resets += 1
                                if range_resets > 3:
                                    raise RuntimeError("Server repeatedly returned a mismatched Content-Range (HTTP 206)")
                                try:
                                    _safe_unlink(part_path)
                                except OSError:
                                    force_no_range = True  # restart without Range ("wb" truncates) instead of looping
                                with self._lock:
                                    it_r = self._items.get(download_id)
                                    if it_r:
                                        it_r.downloaded_bytes = 0
                                        it_r.total_bytes = cr_mismatch_total
                                        it_r.etag = ""
                                        it_r.last_modified = ""
                                        self.db.upsert_download(it_r)
                                continue
                        written = existing if append_mode else 0
                        clen_raw = resp.headers.get("content-length") or ""
                        stream_len = int(clen_raw) if clen_raw.isdigit() else 0

                        # CRITICAL: When restarting from byte 0 (200 OK / If-Range mismatch), unlink stale .aetherpart
                        # BEFORE updating ETag/Last-Modified/total_bytes/DB, BEFORE Content-Disposition rename, and BEFORE _ensure_disk_space!
                        _restart_part_long = _win_long_fs_path(part_path)
                        had_stale_part = (not append_mode) and os.path.exists(_restart_part_long)
                        stale_part_removed = True
                        if had_stale_part:
                            _safe_unlink(part_path)  # propagate OSError so DB validators are never reset over a stale file
                            stale_part_removed = not os.path.exists(_restart_part_long)
                        if stale_part_removed:
                            # A fresh full response now (re)writes the part from byte 0: later retries may resume it
                            caller_no_range = False

                        resp_etag = (resp.headers.get("etag") or "").strip()
                        resp_lm = (resp.headers.get("last-modified") or "").strip()
                        resp_accepts_bytes = "bytes" in (resp.headers.get("accept-ranges") or "").lower() or resp.status_code == 206
                        was_force_no_range = force_no_range
                        if stale_part_removed and not append_mode:
                            force_no_range = False
                        if resp_accepts_bytes:
                            supports_range = True
                        elif was_force_no_range:
                            supports_range = False
                        with self._lock:
                            it_r = self._items.get(download_id)
                            if it_r:
                                if resp_accepts_bytes and not it_r.supports_range:
                                    it_r.supports_range = True
                                elif was_force_no_range and not resp_accepts_bytes:
                                    it_r.supports_range = False
                                if not append_mode and (existing > 0 or had_stale_part):
                                    it_r.downloaded_bytes = 0
                                    it_r.total_bytes = stream_len
                                    it_r.etag = resp_etag if (resp_etag and not resp_etag.startswith("W/")) else ""
                                    it_r.last_modified = resp_lm
                                    self.db.upsert_download(it_r)
                                else:
                                    if resp_etag and not resp_etag.startswith("W/"):
                                        it_r.etag = resp_etag
                                    if resp_lm:
                                        it_r.last_modified = resp_lm

                        if not append_mode and raw_cdisp and not cd_applied[0]:
                            cd_name = parse_content_disposition(raw_cdisp)
                            if cd_name:
                                cd_applied[0] = True
                                with self._lock:
                                    it = self._items.get(download_id)
                                    if it and it.filename != cd_name:
                                        reserved = self._reserved_filenames(part_path.parent, download_id)
                                        it.filename = _unique_target_path(part_path.parent, cd_name, reserved=reserved).name
                                        it.category = infer_category(it.filename)
                                        part_path = Path(f"{part_path.parent / it.filename}.aetherpart")
                                        self._active_part_paths[download_id] = part_path
                                        self.db.upsert_download(it)

                        expected_total = (written + stream_len) if (append_mode and stream_len > 0) else stream_len
                        if expected_total > 0:
                            _ensure_disk_space(part_path.parent, expected_total, already_allocated=written)

                        final_written = self._consume_single_stream_chunks(
                            download_id,
                            self._iter_http_stream(resp, should_stop, initial_offset=written),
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
                except (
                    _QuotaCooldownError,
                    _PermanentHttpError,
                    _InsufficientDiskSpaceError,
                    _DownloadCancelled,
                    _DownloadPaused,
                    httpx.ProxyError,
                ):
                    raise
                except (httpx.ConnectError, httpx.ConnectTimeout) as c_exc:
                    if should_stop():
                        break
                    if (proxy_url or local_address) and existing <= initial_existing:
                        raise c_exc
                    if self._has_preintercept_verdict(download_id):
                        raise c_exc
                    attempt += 1
                    if attempt > MAX_CHUNK_RETRIES:
                        raise c_exc
                    self._sleep_interruptible(float(attempt), should_stop)
                except _HtmlResponseError:
                    try:
                        if _fs_exists(part_path) and _fs_stat(part_path).st_size == 0:
                            _safe_unlink(part_path)
                    except OSError:
                        pass
                    raise
                except Exception as exc:
                    if _is_disk_full_error(exc):
                        raise _InsufficientDiskSpaceError(
                            "Disk became full while writing download — free up space and retry."
                        ) from exc
                    if should_stop():
                        break
                    attempt += 1
                    if attempt > MAX_CHUNK_RETRIES:
                        raise exc
                    self._sleep_interruptible(float(attempt), should_stop)
                finally:
                    if host_key and quota_buf[0] > 0:
                        self.quotas.record_transfer(host_key, quota_buf[0])
                        quota_buf[0] = 0

        with self._lock:
            it = self._items.get(download_id)
            if it:
                _end_part_long = _win_long_fs_path(part_path)
                it.downloaded_bytes = os.stat(_end_part_long).st_size if os.path.exists(_end_part_long) else 0
                self.db.upsert_download(it)
