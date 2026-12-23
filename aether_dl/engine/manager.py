# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Core `DownloadManager` queue scheduler, route/quota reconciler, and worker lifecycle orchestrator."""

from __future__ import annotations

import base64
import dataclasses
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import threading
import time
from typing import Any, Callable

import httpx

from ..archives import _ArchivePasswordError, _is_extractable_archive_name
from ..database import Database
from ..debrid import is_debrid_cdn_url
from ..fs_io import (
    _DownloadCancelled,
    _DownloadPaused,
    _InsufficientDiskSpaceError,
    _fs_exists,
    _fs_is_dir,
    _fs_is_file,
    _fs_stat,
    _safe_rmtree,
    _safe_unlink,
    _signal_process_group,
)
from ..host_resolvers import HostCooldownDetected
from ..mega_engine import parse_mega_url
from ..models import AppSettings, DownloadItem
from ..net_utils import callable_accepts_kwarg, filter_supported_kwargs, is_loopback_url
from ..proxy_manager import (
    DUAL_STACK_DIRECT_IDS,
    NoHealthyProxyError,
    ProxyManager,
    RouteSpec,
    base_proxy_id,
    redact_proxy_secrets,
)
from ..quotas import QuotaTracker, host_key_from_url, is_ip_scoped_quota_host
from ..torrent_engine import (
    _normalize_infohash_hex,
    load_torrent_b64_from_resolved,
    parse_magnet_url,
    parse_torrent_bytes,
    resolve_torrent_engine_id,
)
from .adapters import _ProtocolAdaptersMixin
from .archive_webkit import _ArchiveAndWebKitMixin
from .constants import (
    MAX_ROUTE_FAILOVER_HOPS,
    _PermanentHttpError,
    _QuotaCooldownError,
    _scrub_cookie_header,
)
from .hooks import (
    _get_yt_dlp,
    compute_file_sha256,
    create_torrent_backend,
    detect_archive_file_encryption,
    extract_archive,
    get_resolve_file_host_fn,
    is_file_host,
    save_torrent_bytes_to_disk,
)
from .http_multichunk import _HttpMultiChunkMixin
from .http_single import _HttpSingleAndProbeMixin
from .limiter import TokenBucketLimiter
from .reconnect import _ReconnectMixin


class DownloadManager(
    _ArchiveAndWebKitMixin,
    _ReconnectMixin,
    _ProtocolAdaptersMixin,
    _HttpSingleAndProbeMixin,
    _HttpMultiChunkMixin,
):
    """Schedules and executes concurrent HTTP, MEGA, BitTorrent, FTP, Data-URI, and yt-dlp downloads."""

    def __init__(
        self,
        db: Database,
        settings: AppSettings,
        on_update: Callable[[dict[str, Any]], None] | None = None,
        on_notify: Callable[[str, str], None] | None = None,
        on_toast: Callable[[str, str, str], None] | None = None,
        on_password_detected: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.db = db
        self.settings = settings
        self._on_update = on_update
        self._on_notify = on_notify
        self._on_toast = on_toast
        self._on_password_detected = on_password_detected
        self._item_passwords: dict[str, str] = {}
        self._set_passwords: dict[str, str] = {}

        self._lock = threading.RLock()
        self._broadcast_lock = threading.Lock()
        self._items: dict[str, DownloadItem] = {}
        for item in self.db.get_all_downloads():
            self._items[item.id] = item

        self._active_threads: dict[str, threading.Thread] = {}
        self._extra_threads: set[threading.Thread] = set()
        self._active_extract_procs: dict[str, set[subprocess.Popen[bytes]]] = {}
        self._extracting_sets: set[str] = set()
        self._downloaded_ready_ids: set[str] = set()
        self._manual_extract_cancels: dict[str, threading.Event] = {}
        self._delete_on_cancel: set[str] = set()
        self._stop_seed_flags: dict[str, threading.Event] = {}
        self._pause_flags: dict[str, threading.Event] = {}
        self._cancel_flags: dict[str, threading.Event] = {}
        self._active_part_paths: dict[str, Path] = {}
        self._cancelled_parts: dict[str, Path] = {}
        self._ytdlp_stems: dict[str, tuple[Path, str]] = {}
        self._cancelled_ytdlp_stems: dict[str, tuple[Path, str]] = {}
        self._last_progress_ts: dict[str, float] = {}
        self._webkit_cancels: dict[str, Callable[[], None]] = {}
        self._webkit_last_persist: dict[str, float] = {}
        self._preintercept_verdicts: dict[str, Callable[[bool, str], None]] = {}
        self._backend_lock = threading.Lock()

        self._limiter = TokenBucketLimiter(settings.speed_limit_kbps)
        self.quotas = QuotaTracker(db)
        self.proxies = ProxyManager(db, self.quotas)
        self._reconnect_lock = threading.Lock()
        self._reconnect_pending = False
        self._reconnect_waiters: set[str] = set()
        self._reconnect_success_gen: int = 0
        self._last_reconnect_ok: dict[str, Any] = {}
        self._reconnect_proc: subprocess.Popen[bytes] | None = None
        self._last_auto_reconnect_mono: float = 0.0
        self._ip_probe_url: str = "https://api.ipify.org?format=json"
        self._reconnect_poll_attempts: int = 6
        self._reconnect_poll_interval: float = 1.0
        self.torrent_rpc = create_torrent_backend(settings.torrent_engine)
        self._single_conn_hosts: set[str] = set()
        self._host_chunk_caps: dict[str, tuple[int, float]] = {}
        self._host_cap_set_at: dict[str, float] = {}
        self._cffi_tls_hosts: dict[str, float] = {}
        self._speed_history: list[float] = [0.0] * 60
        self._peak_speed_bps: float = 0.0
        self._stop_manager = threading.Event()
        self._scheduler_wake = threading.Event()
        self._force_queued_ids: set[str] = set()
        self._on_archive_passwords_changed: Callable[[str], None] | None = None
        self._last_broadcast = 0.0

        self._scheduler_thread = threading.Thread(
            target=self._scheduler_loop, name="aether-scheduler", daemon=True
        )
        self._scheduler_thread.start()

    def set_callbacks(
        self,
        on_update: Callable[[dict[str, Any]], None] | None,
        on_notify: Callable[[str, str], None] | None = None,
        on_toast: Callable[[str, str, str], None] | None = None,
        on_password_detected: Callable[[dict[str, Any]], None] | None = None,
        on_archive_passwords_changed: Callable[[str], None] | None = None,
    ) -> None:
        self._on_update = on_update
        self._on_notify = on_notify
        self._on_toast = on_toast
        self._on_password_detected = on_password_detected
        if on_archive_passwords_changed is not None:
            self._on_archive_passwords_changed = on_archive_passwords_changed

    def register_preintercept_verdict(
        self,
        download_id: str,
        callback: Callable[[bool, str], None],
    ) -> None:
        """Register a one-shot callback fired as soon as the first HTTP response headers confirm binary vs HTML/error."""
        if not download_id or not callable(callback):
            return
        with self._lock:
            self._preintercept_verdicts[download_id] = callback

    def clear_preintercept_verdict(self, download_id: str) -> None:
        """Remove an unfired pre-intercept verdict watcher (e.g. if the browser capture caller timed out)."""
        with self._lock:
            self._preintercept_verdicts.pop(download_id, None)

    def _has_preintercept_verdict(self, download_id: str) -> bool:
        with self._lock:
            return download_id in self._preintercept_verdicts

    def _signal_preintercept_verdict(self, download_id: str, ok: bool, reason: str = "") -> bool:
        """Deliver a one-shot pre-intercept verdict if one is registered for `download_id`."""
        with self._lock:
            cb = self._preintercept_verdicts.pop(download_id, None)
        if cb is None:
            return False
        try:
            cb(bool(ok), str(reason or ""))
        except Exception:
            pass
        return True

    def _has_active_torrents(self, exclude_id: str | None = None) -> bool:
        with self._lock:
            for did, it in self._items.items():
                if did == exclude_id or it.engine != "torrent":
                    continue
                if it.status in ("downloading", "seeding"):
                    return True
                t = self._active_threads.get(did)
                if t is not None and t.is_alive():
                    return True
            return False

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
                # Clear backend-specific torrent_gid on paused/queued torrents so stale GIDs aren't sent to new engine
                cleared: list[DownloadItem] = []
                with self._lock:
                    for it in self._items.values():
                        if it.engine == "torrent" and it.torrent_gid and it.status not in ("downloading", "seeding"):
                            it.torrent_gid = ""
                            cleared.append(it)
                    if cleared:
                        self.db.upsert_downloads_batch(cleared)

    def update_settings(self, settings: AppSettings) -> None:
        with self._lock:
            prev = self.settings
            prev_proxy_sig = (
                str(getattr(prev, "proxy_mode", "off") or "off"),
                bool(getattr(prev, "proxy_bypass_debrid", True)),
                bool(getattr(prev, "proxy_capture_affinity", True)),
                str(getattr(prev, "proxy_hosts_filter", "") or ""),
                bool(getattr(prev, "quota_auto_resume", True)),
                bool(getattr(prev, "dual_stack_failover", True)),
            )
            prev_auto_extract = bool(getattr(prev, "auto_extract", True))
            self.settings = settings
            self._limiter.set_limit_kbps(settings.speed_limit_kbps)
            new_auto_extract = bool(getattr(settings, "auto_extract", True))
            if new_auto_extract != prev_auto_extract:
                ae_changed: list[DownloadItem] = []
                for it in self._items.values():
                    if it.status in ("queued", "downloading", "paused"):
                        it.auto_extract = new_auto_extract
                        ae_changed.append(it)
                if ae_changed:
                    self.db.upsert_downloads_batch(ae_changed)
            new_proxy_sig = (
                str(getattr(settings, "proxy_mode", "off") or "off"),
                bool(getattr(settings, "proxy_bypass_debrid", True)),
                bool(getattr(settings, "proxy_capture_affinity", True)),
                str(getattr(settings, "proxy_hosts_filter", "") or ""),
                bool(getattr(settings, "quota_auto_resume", True)),
                bool(getattr(settings, "dual_stack_failover", True)),
            )
        if prev_proxy_sig != new_proxy_sig:
            self._refresh_quota_paused_items()
        self._sync_torrent_backend()
        with self._backend_lock:
            rpc = self.torrent_rpc
        limit_kwargs: dict[str, Any] = {
            "max_peers": settings.torrent_max_peers,
            "sequential": settings.torrent_sequential,
        }
        for opt_kw, opt_val in (
            ("enable_dht", settings.torrent_enable_dht),
            ("require_encryption", settings.torrent_require_encryption),
            ("listen_port", settings.torrent_listen_port),
        ):
            if callable_accepts_kwarg(rpc.update_global_limits, opt_kw):
                limit_kwargs[opt_kw] = opt_val
        rpc.update_global_limits(
            settings.speed_limit_kbps,
            settings.torrent_upload_limit_kbps,
            **limit_kwargs,
        )

    def _reconcile_proxy_routes_locked(
        self,
        *,
        now_wall: float | None = None,
        reconcile_routes: bool = True,
    ) -> list[DownloadItem]:
        """Reconcile non-running item route badges and refresh/wake quota-paused items (caller holds `_lock`)."""
        ts = time.time() if now_wall is None else now_wall
        mode = str(getattr(self.settings, "proxy_mode", "off") or "off").strip().lower()
        hosts_filter = str(getattr(self.settings, "proxy_hosts_filter", "") or "")
        bypass_debrid = bool(getattr(self.settings, "proxy_bypass_debrid", True))
        auto_resume = bool(getattr(self.settings, "quota_auto_resume", True))

        live_labels: dict[str, str] = {}
        if reconcile_routes and mode in ("auto_rotate", "always_proxy"):
            try:
                for p in self.proxies.list_proxies(for_ui=True):
                    if isinstance(p, dict) and p.get("id") and bool(p.get("healthy", p.get("enabled", True))):
                        clean_l = re.sub(r"[\x00-\x1f\x7f]+", " ", str(p.get("label") or "")).strip()[:80]
                        live_labels[str(p["id"])] = clean_l
            except Exception:
                live_labels = {}

        changed: list[DownloadItem] = []
        for it in self._items.values():
            if it.status not in ("queued", "paused", "failed"):
                continue
            item_changed = False
            is_deb = self._is_debrid_item(it)
            raw_hk = (
                it.host_key
                or host_key_from_url(it.url)
                or host_key_from_url(it.resolved_url or "")
            ).strip().lower()
            eff_hk = "" if (is_deb and bypass_debrid) else raw_hk

            eff_target_url = self._target_url_for_item(it)

            if reconcile_routes:
                low_u = (it.url or "").lower()
                if low_u.startswith("data:"):
                    eff_eng = "data"
                elif low_u.startswith(("ftp://", "ftps://")):
                    eff_eng = "ftp"
                elif low_u.startswith("magnet:"):
                    eff_eng = "torrent"
                else:
                    eff_eng = it.engine

                cur_rid = str(it.route_id or "direct").strip() or "direct"
                cur_lbl = str(it.route_label or "")
                ds_enabled = bool(getattr(self.settings, "dual_stack_failover", True))
                if (
                    eff_eng in ("data", "ftp", "torrent")
                    or (it.url and is_loopback_url(it.url))
                    or (is_deb and bypass_debrid)
                    or (
                        mode in ("auto_rotate", "always_proxy")
                        and not ProxyManager._matches_hosts_filter(hosts_filter, eff_hk, it.url)
                    )
                ):
                    target_rid, target_lbl = "direct", ""
                elif mode not in ("auto_rotate", "always_proxy"):
                    if (
                        ds_enabled
                        and eff_hk
                        and is_ip_scoped_quota_host(eff_hk, it.url)
                        and self.quotas.get_active_cooldown(eff_hk, "direct") > ts
                    ):
                        try:
                            rt = self.proxies.select_route(
                                self.settings,
                                host_key=eff_hk,
                                url=it.url,
                                target_url=eff_target_url,
                                is_debrid=is_deb,
                                preferred_route_id=cur_rid if cur_rid in DUAL_STACK_DIRECT_IDS else "",
                                allow_dns_lookup=False,
                            )
                        except NoHealthyProxyError:
                            rt = RouteSpec.direct()
                        target_rid = rt.route_id
                        target_lbl = "" if rt.route_id == "direct" else rt.label
                    else:
                        target_rid, target_lbl = "direct", ""
                elif cur_rid in DUAL_STACK_DIRECT_IDS:
                    ds_cands = (
                        self.proxies._dual_stack_route_ids(
                            self.settings,
                            eff_hk,
                            it.url,
                            target_url=eff_target_url,
                            now=ts,
                            allow_dns_lookup=False,
                        )
                        if (mode == "auto_rotate" and ds_enabled and eff_hk)
                        else []
                    )
                    if (
                        cur_rid in ds_cands
                        and self.quotas.get_active_cooldown(eff_hk, "direct") > ts
                        and self.quotas.get_active_cooldown(eff_hk, cur_rid) <= ts
                        and not live_labels
                    ):
                        rt_ds = ProxyManager._mint_dual_stack_route(cur_rid)
                        target_rid, target_lbl = rt_ds.route_id, rt_ds.label
                    else:
                        try:
                            rt = self.proxies.select_route(
                                self.settings,
                                host_key=eff_hk,
                                url=it.url,
                                target_url=eff_target_url,
                                is_debrid=is_deb,
                                allow_dns_lookup=False,
                            )
                        except NoHealthyProxyError:
                            rt = RouteSpec.direct()
                        target_rid = rt.route_id
                        target_lbl = (
                            ""
                            if rt.route_id == "direct"
                            else re.sub(r"[\x00-\x1f\x7f]+", " ", str(rt.label or "")).strip()[:80]
                        )
                elif cur_rid != "direct":
                    pid = base_proxy_id(cur_rid)
                    keep = pid in live_labels
                    if (
                        keep
                        and mode == "auto_rotate"
                        and it.quality_label != "Captured"
                        and not is_ip_scoped_quota_host(eff_hk, it.url)
                    ):
                        keep = False
                    if keep:
                        target_rid = cur_rid
                        target_lbl = live_labels[pid] or cur_lbl
                    else:
                        try:
                            rt = self.proxies.select_route(
                                self.settings,
                                host_key=eff_hk,
                                url=it.url,
                                target_url=eff_target_url,
                                is_debrid=is_deb,
                                allow_dns_lookup=False,
                            )
                        except NoHealthyProxyError:
                            rt = RouteSpec.direct()
                        target_rid = rt.route_id
                        target_lbl = (
                            ""
                            if rt.route_id == "direct"
                            else re.sub(r"[\x00-\x1f\x7f]+", " ", str(rt.label or "")).strip()[:80]
                        )
                elif mode == "always_proxy" or (
                    mode == "auto_rotate"
                    and eff_hk
                    and is_ip_scoped_quota_host(eff_hk, it.url)
                    and self.quotas.get_active_cooldown(eff_hk, "direct") > ts
                ):
                    try:
                        rt = self.proxies.select_route(
                            self.settings,
                            host_key=eff_hk,
                            url=it.url,
                            target_url=eff_target_url,
                            is_debrid=is_deb,
                            allow_dns_lookup=False,
                        )
                    except NoHealthyProxyError:
                        rt = RouteSpec.direct()
                    target_rid = rt.route_id
                    target_lbl = (
                        ""
                        if rt.route_id == "direct"
                        else re.sub(r"[\x00-\x1f\x7f]+", " ", str(rt.label or "")).strip()[:80]
                    )
                else:
                    target_rid, target_lbl = "direct", ""

                if it.route_id != target_rid or it.route_label != target_lbl:
                    it.route_id = target_rid
                    it.route_label = target_lbl
                    item_changed = True

            if it.status == "paused" and it.quota_reset_at > 0.0 and it.engine != "webkit":
                if raw_hk:
                    cands = self.proxies.candidate_route_ids(
                        self.settings,
                        raw_hk,
                        url=it.url,
                        target_url=eff_target_url,
                        is_debrid=is_deb,
                        allow_dns_lookup=False,
                    )
                    if not cands:
                        # Under always_proxy with 0 healthy proxies, keep active quota timer paused rather than
                        # falsely seeing 0.0 cooldown and waking into an immediate NoHealthyProxyError failure.
                        if 0.0 < it.quota_reset_at <= ts and auto_resume and not self._reconnect_pending:
                            it.status = "queued"
                            it.quota_reset_at = 0.0
                            it.error = ""
                            it.speed_bps = 0.0
                            it.upload_bps = 0.0
                            it.eta_seconds = 0
                            item_changed = True
                    else:
                        cur_cd = self.quotas.get_earliest_cooldown(raw_hk, cands)
                        if cur_cd <= ts:
                            if "direct" in cands and self.quotas.get_active_cooldown(raw_hk, "direct") <= ts:
                                self.quotas.clear_cooldown(raw_hk, route_id="direct")
                            if auto_resume and not self._reconnect_pending:
                                it.status = "queued"
                                it.quota_reset_at = 0.0
                                it.error = ""
                                it.speed_bps = 0.0
                                it.upload_bps = 0.0
                                it.eta_seconds = 0
                                item_changed = True
                            elif it.quota_reset_at > ts:
                                it.quota_reset_at = ts
                                item_changed = True
                        elif abs(cur_cd - float(it.quota_reset_at)) > 0.5:
                            it.quota_reset_at = cur_cd
                            item_changed = True
                elif 0.0 < it.quota_reset_at <= ts and auto_resume and not self._reconnect_pending:
                    it.status = "queued"
                    it.quota_reset_at = 0.0
                    it.error = ""
                    it.speed_bps = 0.0
                    it.upload_bps = 0.0
                    it.eta_seconds = 0
                    item_changed = True

            if item_changed:
                changed.append(it)

        if changed:
            self.db.upsert_downloads_batch(changed)
        return changed

    @staticmethod
    def _target_url_for_item(it: DownloadItem) -> str:
        hk = str(getattr(it, "host_key", "") or "").strip().lower()
        raw_u = str(getattr(it, "url", "") or "").strip()
        if getattr(it, "engine", "") == "mega" or hk == "mega" or parse_mega_url(raw_u) is not None:
            return ""
        res = str(getattr(it, "resolved_url", "") or "").strip()
        if res and res.startswith(("http://", "https://")) and not is_loopback_url(res):
            return res
        return ""

    def _prewarm_dual_stack_for_paused(self) -> None:
        """Warm target dual-stack DNS cache OUTSIDE `self._lock` for quota-paused & direct-cooled queued items."""
        now_ts = time.time()
        with self._lock:
            if self._reconnect_pending or not bool(getattr(self.settings, "dual_stack_failover", True)):
                return
            targets: list[tuple[str, str]] = []
            for it in self._items.values():
                if not it.url:
                    continue
                hk = (
                    it.host_key
                    or host_key_from_url(it.url)
                    or host_key_from_url(it.resolved_url or "")
                ).strip().lower()
                if (it.status == "paused" and it.quota_reset_at > 0.0) or (
                    it.status == "queued" and hk and self.quotas.get_active_cooldown(hk, "direct") > now_ts
                ):
                    eff_u = self._target_url_for_item(it) or it.url
                    targets.append((eff_u, hk))
        if not targets:
            return
        fam_fn = getattr(self.proxies, "detect_local_ip_families", None)
        ds_fn = getattr(self.proxies, "resolve_target_dual_stack_order", None)
        if not callable(fam_fn) or not callable(ds_fn):
            return
        if not fam_fn().get("dual_stack"):
            return
        seen: set[tuple[str, str]] = set()
        for u, hk in targets:
            if (u, hk) not in seen:
                seen.add((u, hk))
                try:
                    ds_fn(u, hk, allow_dns_lookup=True)
                except Exception:
                    pass

    def reconcile_proxy_routes(self, *, emit: bool = True) -> int:
        """Reconcile non-active item proxy badges (`Via:`) and refresh/wake eligible quota-paused downloads."""
        self._prewarm_dual_stack_for_paused()
        with self._lock:
            changed = self._reconcile_proxy_routes_locked(reconcile_routes=True)
        if changed and emit:
            self._emit_update(force=True)
        return len(changed)

    def _refresh_quota_paused_items(self) -> int:
        """Internal settings-change reconciliation hook (keeps `reconcile_proxy_routes()` single-dispatch from bridge)."""
        self._prewarm_dual_stack_for_paused()
        with self._lock:
            changed = self._reconcile_proxy_routes_locked(reconcile_routes=True)
        if changed:
            self._scheduler_wake.set()
            self._emit_update(force=True)
        return len(changed)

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
            downloads_list = [item.to_dict(for_ui=True) for item in ordered]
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
        with self._broadcast_lock:
            if not force and (now - self._last_broadcast) < 0.22:
                return
            self._last_broadcast = now
        cb = self._on_update
        if cb:
            try:
                if getattr(cb, "_fetches_live_snapshot", False):
                    cb({})
                else:
                    cb(self.get_snapshot())
            except Exception:
                pass

    @staticmethod
    def _torrent_infohash_for_item(item: DownloadItem) -> str:
        """Extract normalized uppercase 40-char hex infohash for a torrent DownloadItem, or ''."""
        if item.engine != "torrent":
            return ""
        for cand in (item.url, item.resolved_url):
            if cand and cand.lower().startswith("magnet:"):
                h = _normalize_infohash_hex(str(parse_magnet_url(cand).get("info_hash") or ""))
                if h:
                    return h
        # Fast O(1) stem extraction for `torrent-file://.../<40_or_64_hex>.torrent` (avoids disk read + bdecode under _lock)
        res_u = str(item.resolved_url or "")
        if res_u.startswith("torrent-file://"):
            tf_stem = Path(res_u[len("torrent-file://") :]).stem
            h_stem = _normalize_infohash_hex(tf_stem)
            if h_stem:
                return h_stem
        b64_data = load_torrent_b64_from_resolved(res_u)
        if b64_data:
            try:
                meta = parse_torrent_bytes(base64.b64decode(b64_data))
                h = _normalize_infohash_hex(str(meta.get("info_hash") or ""))
                if h:
                    return h
            except Exception:
                pass
        return ""

    def _has_active_torrent_infohash(self, item: DownloadItem, extra_active: set[str] | None = None) -> tuple[bool, str]:
        """Check whether another live/queued torrent already shares `item`'s infohash (caller holds `_lock`)."""
        if item.engine != "torrent":
            return False, ""
        ih = self._torrent_infohash_for_item(item)
        if not ih:
            return False, ""
        if extra_active is not None and ih in extra_active:
            return True, ih
        for did, existing in self._items.items():
            if did == item.id or existing.engine != "torrent":
                continue
            if existing.status in ("queued", "downloading", "seeding", "extracting"):
                if self._torrent_infohash_for_item(existing) == ih:
                    return True, ih
        return False, ih

    def enqueue_items(self, items: list[DownloadItem]) -> list[DownloadItem]:
        added: list[DownloadItem] = []
        to_persist: list[DownloadItem] = []
        has_any_torrent = any(item.engine == "torrent" for item in items)
        with self._lock:
            existing_hashes: dict[str, DownloadItem] = {}
            if has_any_torrent:
                for existing in self._items.values():
                    if existing.engine == "torrent" and existing.status in ("queued", "downloading", "paused", "seeding", "extracting"):
                        eh = self._torrent_infohash_for_item(existing)
                        if eh:
                            existing_hashes[eh] = existing
            for item in items:
                if item.engine == "torrent":
                    raw_b64_bytes: bytes | None = None
                    ih_new = ""
                    if (item.resolved_url or "").startswith("torrent-b64://"):
                        try:
                            raw_b64_bytes = base64.b64decode(item.resolved_url[len("torrent-b64://") :])
                            meta = parse_torrent_bytes(raw_b64_bytes)
                            ih_new = _normalize_infohash_hex(str(meta.get("info_hash") or ""))
                        except Exception:
                            raw_b64_bytes = None
                    if not ih_new:
                        ih_new = self._torrent_infohash_for_item(item)
                    if ih_new and ih_new in existing_hashes:
                        dup = existing_hashes[ih_new]
                        if dup.status == "paused":
                            dup.status = "queued"
                            dup.error = ""
                            to_persist.append(dup)
                        added.append(dup)
                        continue
                    # Only persist .torrent payload to disk AFTER deduplication confirms this is a new transfer
                    if raw_b64_bytes is not None and ih_new:
                        try:
                            item.resolved_url = save_torrent_bytes_to_disk(raw_b64_bytes, ih_new.lower())
                        except Exception:
                            pass
                    if ih_new:
                        existing_hashes[ih_new] = item
                self._items[item.id] = item
                to_persist.append(item)
                added.append(item)
            if to_persist:
                self.db.upsert_downloads_batch(to_persist, allow_resurrect=True)
        self._scheduler_wake.set()
        self._emit_update(force=True)
        return added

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
            is_dup, _ih = self._has_active_torrent_infohash(item)
            if is_dup:
                item.error = "This torrent is already active in your download queue"
                self.db.upsert_download(item)
                early_emit = True
            else:
                early_emit = False
                max_prio = max((i.priority for i in self._items.values()), default=0)
                item.priority = max_prio + 1
                item.error = ""
                item.quota_reset_at = 0.0
                if item.host_key and self._earliest_item_cooldown(item) > 0.0:
                    self.quotas.clear_cooldown(item.host_key)
                if self._reconnect_pending or (
                    download_id in self._active_threads and self._active_threads[download_id].is_alive()
                ):
                    # Reconnect is in flight or previous worker is still unwinding; queue with force-start override
                    # so scheduler launches it immediately once safe (even if max_concurrent slots are full).
                    item.status = "queued"
                    self._force_queued_ids.add(download_id)
                    self.db.upsert_download(item)
                    early_emit = True
                else:
                    self._force_queued_ids.discard(download_id)
                    pause_ev = threading.Event()
                    cancel_ev = threading.Event()
                    self._pause_flags[item.id] = pause_ev
                    self._cancel_flags[item.id] = cancel_ev
                    item.status = "downloading"
                    self.db.upsert_download(item)
                    worker = threading.Thread(
                        target=self._run_worker,
                        args=(item.id, pause_ev, cancel_ev),
                        name=f"aether-dl-force-{item.id}",
                        daemon=True,
                    )
                    self._active_threads[item.id] = worker
                    worker.start()
        if early_emit:
            self._scheduler_wake.set()
        self._emit_update(force=True)
        if early_emit:
            return

    def compute_sha256(self, download_id: str) -> str:
        """Compute and persist SHA-256 hash of a completed download file."""
        with self._lock:
            item = self._items.get(download_id)
            if not item:
                raise ValueError("Download not found")
            if item.status != "completed":
                raise ValueError("SHA-256 can only be computed for completed downloads")
            file_path = Path(item.save_dir) / item.filename

        if not _fs_exists(file_path):
            raise FileNotFoundError(f"File not found on disk: {file_path}")
        if _fs_is_dir(file_path):
            raise ValueError("SHA-256 verification is only supported for single files, not multi-file folders")

        digest = compute_file_sha256(file_path)
        with self._lock:
            item = self._items.get(download_id)
            if item:
                item.sha256 = digest
                self.db.upsert_download(item)
        self._scheduler_wake.set()
        self._emit_update(force=True)
        return digest

    def pause(self, download_id: str) -> None:
        torrent_gid = ""
        wk_cancel: Callable[[], None] | None = None
        with self._backend_lock:
            rpc = self.torrent_rpc
        with self._lock:
            item = self._items.get(download_id)
            if not item:
                return
            if download_id in self._stop_seed_flags and self._stop_seed_flags[download_id].is_set():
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
            rpc.pause(torrent_gid)
        self._record_zero_if_idle()
        self._emit_update(force=True)

    def stop_seeding(self, download_id: str) -> None:
        """Finish a seeding BitTorrent download cleanly without deleting downloaded files.

        Signals the active worker to stop seeding and run full post-download completion
        (auto-extraction, file-size finalization, and notifications).
        """
        torrent_gid = ""
        has_live_worker = False
        with self._backend_lock:
            rpc = self.torrent_rpc
        with self._lock:
            item = self._items.get(download_id)
            if not item or item.status != "seeding":
                return
            t = self._active_threads.get(download_id)
            has_live_worker = bool(t is not None and t.is_alive())
            if has_live_worker:
                ev = self._stop_seed_flags.setdefault(download_id, threading.Event())
                ev.set()
            else:
                torrent_gid = item.torrent_gid
                item.torrent_gid = ""
                item.status = "completed"
                item.speed_bps = 0.0
                item.upload_bps = 0.0
                item.eta_seconds = 0
                item.completed_at = item.completed_at or time.time()
                self.db.upsert_download(item)
        if not has_live_worker:
            if torrent_gid:
                rpc.remove(torrent_gid)
            self._record_zero_if_idle()
            self._emit_update(force=True)

    def clear_host_cooldown(self, host_key: str, route_id: str | None = None) -> int:
        """Clear a host's quota cooldown (for one route or all routes) and re-queue eligible downloads."""
        if not host_key:
            return 0
        self.quotas.clear_cooldown(host_key, route_id=route_id)
        resumed: list[DownloadItem] = []
        updated_paused: list[DownloadItem] = []
        with self._lock:
            for it in self._items.values():
                if it.host_key == host_key and it.status == "paused" and it.quota_reset_at > 0.0:
                    rem_cd = 0.0 if route_id is None else self._earliest_item_cooldown(it)
                    if rem_cd <= 0.0:
                        it.status = "queued"
                        it.quota_reset_at = 0.0
                        it.error = ""
                        it.speed_bps = 0.0
                        it.upload_bps = 0.0
                        it.eta_seconds = 0
                        resumed.append(it)
                    elif rem_cd != it.quota_reset_at:
                        it.quota_reset_at = rem_cd
                        updated_paused.append(it)
            to_persist = resumed + updated_paused
            if to_persist:
                self.db.upsert_downloads_batch(to_persist, allow_resurrect=True)
        if resumed:
            self._scheduler_wake.set()
        self._emit_update(force=True)
        return len(resumed)

    @staticmethod
    def _reset_stale_failed_bytes_locked(item: DownloadItem) -> None:
        """Reset stale non-chunked `downloaded_bytes` when a failed item has no `.aetherpart` on disk."""
        if item.engine in ("http", "mega", "ftp") and not item.chunks:
            part_cand = Path(item.save_dir) / f"{item.filename}.aetherpart"
            if not (_fs_exists(part_cand) and _fs_stat(part_cand).st_size > 0):
                item.downloaded_bytes = 0

    def resume(self, download_id: str) -> None:
        emit = False
        with self._lock:
            item = self._items.get(download_id)
            if not item:
                return
            if item.status in ("paused", "failed"):
                emit = True
                is_dup, _ih = self._has_active_torrent_infohash(item)
                if is_dup:
                    item.error = "This torrent is already active in your download queue"
                    self.db.upsert_download(item)
                else:
                    was_failed = item.status == "failed"
                    self._clear_item_cooldowns_locked(item)
                    item.status = "queued"
                    item.error = ""
                    item.quota_reset_at = 0.0
                    item.speed_bps = 0.0
                    item.upload_bps = 0.0
                    item.eta_seconds = 0
                    if was_failed:
                        self._reset_stale_failed_bytes_locked(item)
                    self.db.upsert_download(item)
        if emit:
            self._scheduler_wake.set()
            self._emit_update(force=True)

    def _clear_item_cooldowns_locked(self, item: DownloadItem) -> None:
        """Clear cooldowns blocking an explicit user Resume/Retry while keeping 'direct' cooled if a proxy is free."""
        eff_hk = (
            item.host_key
            or host_key_from_url(item.url)
            or host_key_from_url(item.resolved_url or "")
        ).strip().lower()
        if not eff_hk:
            return
        now = time.time()
        earliest_cd = self._earliest_item_cooldown(item)
        rid = base_proxy_id(item.route_id or "direct")
        if earliest_cd <= 0.0:
            # In auto_rotate/always_proxy, a free proxy exists — preserve 'direct' cooldown so the proxy is used.
            # In proxy_mode="off", clear dual-stack direct family cooldowns when resuming a quota-paused item.
            if str(getattr(self.settings, "proxy_mode", "off") or "off") == "off" and (
                float(item.quota_reset_at or 0.0) > now
                or any(self.quotas.get_active_cooldown(eff_hk, d_rid) > now for d_rid in DUAL_STACK_DIRECT_IDS)
            ):
                for d_rid in ("direct", *DUAL_STACK_DIRECT_IDS):
                    self.quotas.clear_cooldown(eff_hk, route_id=d_rid)
            return
        if rid == "direct":
            for d_rid in ("direct", *DUAL_STACK_DIRECT_IDS):
                self.quotas.clear_cooldown(eff_hk, route_id=d_rid)
        else:
            self.quotas.clear_cooldown(eff_hk, route_id=rid)
        if self._earliest_item_cooldown(item) > 0.0:
            cands = self.proxies.candidate_route_ids(
                self.settings,
                eff_hk,
                url=item.url,
                target_url=self._target_url_for_item(item),
                is_debrid=self._is_debrid_item(item),
                allow_dns_lookup=False,
            )
            for cand_rid in cands:
                self.quotas.clear_cooldown(eff_hk, route_id=base_proxy_id(cand_rid))

    def retry(self, download_id: str) -> None:
        with self._lock:
            item = self._items.get(download_id)
            if not item or item.status in ("downloading", "extracting", "seeding"):
                return
            is_dup, _ih = self._has_active_torrent_infohash(item)
            if is_dup:
                item.error = "This torrent is already active in your download queue"
                self.db.upsert_download(item)
            else:
                self._clear_item_cooldowns_locked(item)
                was_failed = item.status == "failed"
                item.status = "queued"
                item.error = ""
                item.quota_reset_at = 0.0
                item.speed_bps = 0.0
                item.upload_bps = 0.0
                item.eta_seconds = 0
                if was_failed:
                    self._reset_stale_failed_bytes_locked(item)
                self.db.upsert_download(item)
        self._scheduler_wake.set()
        self._emit_update(force=True)

    def remove(self, download_id: str, delete_file: bool = False) -> None:
        target_path: Path | None = None
        part_path: Path | None = None
        ytdlp_stem_info: tuple[Path, str] | None = None
        torrent_gid = ""
        wk_cancel: Callable[[], None] | None = None
        extract_procs: list[subprocess.Popen[bytes]] = []
        with self._backend_lock:
            rpc = self.torrent_rpc
        with self._lock:
            item = self._items.get(download_id)
            if not item:
                return
            has_live_worker = download_id in self._active_threads and self._active_threads[download_id].is_alive()
            if delete_file and has_live_worker:
                self._delete_on_cancel.add(download_id)
            if download_id in self._cancel_flags:
                self._cancel_flags[download_id].set()
            if download_id in self._pause_flags:
                self._pause_flags[download_id].set()
            m_cancel = self._manual_extract_cancels.get(download_id)
            if m_cancel is not None:
                m_cancel.set()
            self._downloaded_ready_ids.discard(download_id)
            extract_procs = list(self._active_extract_procs.pop(download_id, set()))
            self._item_passwords.pop(download_id, None)
            wk_cancel = self._webkit_cancels.pop(download_id, None)
            ytdlp_stem_info = self._ytdlp_stems.pop(download_id, None)
            if ytdlp_stem_info is not None and has_live_worker:
                self._cancelled_ytdlp_stems[download_id] = ytdlp_stem_info
            self._last_progress_ts.pop(download_id, None)
            torrent_gid = item.torrent_gid
            torrent_file_ref = (
                item.resolved_url[len("torrent-file://") :]
                if (item.resolved_url or "").startswith("torrent-file://")
                else ""
            )
            safe_fn = (item.filename or "").strip()
            save_root = Path(item.save_dir)
            if safe_fn and safe_fn not in (".", ".."):
                target_path = save_root / safe_fn
                part_path = self._active_part_paths.get(download_id) or Path(f"{target_path}.aetherpart")
            else:
                target_path = None
                part_path = self._active_part_paths.get(download_id)
            if part_path is not None and has_live_worker:
                self._cancelled_parts[download_id] = part_path
            del self._items[download_id]
            still_referenced_tf = bool(
                torrent_file_ref
                and any((it.resolved_url or "") == f"torrent-file://{torrent_file_ref}" for it in self._items.values())
            )
            self.db.delete_download(download_id)
            if torrent_file_ref and not still_referenced_tf:
                try:
                    _safe_unlink(torrent_file_ref)
                except OSError:
                    pass

        for ep in extract_procs:
            self._kill_process_tree(ep)

        if wk_cancel:
            try:
                wk_cancel()
            except Exception:
                pass
        if torrent_gid:
            try:
                rpc.remove(torrent_gid, delete_files=delete_file)
            except TypeError:
                rpc.remove(torrent_gid)
        if part_path and _fs_exists(part_path) and not (os.name == "nt" and has_live_worker):
            try:
                _safe_unlink(part_path)
            except OSError:
                pass
        if ytdlp_stem_info is not None:
            yd_dir, yd_stem = ytdlp_stem_info
            try:
                for p in yd_dir.iterdir():
                    if _fs_is_file(p) and p.name.startswith(f"{yd_stem}.") and (
                        p.name.endswith((".part", ".ytdl")) or ".f" in p.name[len(yd_stem):]
                    ):
                        _safe_unlink(p)
            except OSError:
                pass
        if delete_file and target_path and _fs_exists(target_path):
            try:
                root_res = save_root.resolve()
                tgt_res = target_path.resolve()
                if tgt_res != root_res and tgt_res.is_relative_to(root_res):
                    if _fs_is_dir(target_path):
                        _safe_rmtree(target_path)
                    else:
                        _safe_unlink(target_path)
            except OSError:
                pass
        self._record_zero_if_idle()
        self._emit_update(force=True)

    def start_all(self) -> None:
        now_wall = time.time()
        with self._lock:
            claimed_hashes: set[str] = set()
            changed: list[DownloadItem] = []
            for item in self._items.values():
                if (item.status in ("failed", "paused")) and item.engine != "webkit":
                    if item.status == "paused" and item.quota_reset_at > 0.0 and item.host_key:
                        # Keep quota-paused items paused (with a fresh countdown) while EVERY candidate route is still
                        # cooling down; the scheduler auto-resumes them exactly when the earliest route frees up (or, with
                        # quota_auto_resume=False, the countdown stays visible instead of a silently stuck "queued").
                        cd = self._earliest_item_cooldown(item)
                        if cd > now_wall:
                            if abs(cd - float(item.quota_reset_at)) > 0.5:
                                item.quota_reset_at = cd
                                changed.append(item)
                            continue
                    is_dup, ih = self._has_active_torrent_infohash(item, extra_active=claimed_hashes)
                    if is_dup:
                        continue
                    if ih:
                        claimed_hashes.add(ih)
                    was_failed = item.status == "failed"
                    item.status = "queued"
                    item.error = ""
                    item.quota_reset_at = 0.0
                    item.speed_bps = 0.0
                    item.upload_bps = 0.0
                    item.eta_seconds = 0
                    if was_failed:
                        self._reset_stale_failed_bytes_locked(item)
                    changed.append(item)
            if changed:
                self.db.upsert_downloads_batch(changed)
        self._scheduler_wake.set()
        self._emit_update(force=True)

    def retry_failed(self) -> int:
        """Re-queue all failed non-webkit downloads and return how many were requeued."""
        changed: list[DownloadItem] = []
        with self._lock:
            claimed_hashes: set[str] = set()
            for item in self._items.values():
                if item.status == "failed" and item.engine != "webkit":
                    is_dup, ih = self._has_active_torrent_infohash(item, extra_active=claimed_hashes)
                    if is_dup:
                        continue
                    if ih:
                        claimed_hashes.add(ih)
                    item.status = "queued"
                    item.error = ""
                    item.quota_reset_at = 0.0
                    item.speed_bps = 0.0
                    item.upload_bps = 0.0
                    item.eta_seconds = 0
                    self._reset_stale_failed_bytes_locked(item)
                    changed.append(item)
            if changed:
                self.db.upsert_downloads_batch(changed)
        if changed:
            self._scheduler_wake.set()
            self._emit_update(force=True)
        return len(changed)

    def pause_all(self) -> None:
        wk_cancels: list[Callable[[], None]] = []
        torrent_gids: list[str] = []
        changed: list[DownloadItem] = []
        with self._lock:
            for did, item in list(self._items.items()):
                if did in self._stop_seed_flags and self._stop_seed_flags[did].is_set():
                    continue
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
                    if wk_cb is not None:
                        item.error = "Browser stream paused (use Verify in App to re-capture)"
                    changed.append(item)
            if changed:
                self.db.upsert_downloads_batch(changed)
        for wk_cb in wk_cancels:
            try:
                wk_cb()
            except Exception:
                pass
        with self._backend_lock:
            rpc = self.torrent_rpc
        for tgid in torrent_gids:
            rpc.pause(tgid)
        self._record_zero_if_idle()
        self._emit_update(force=True)

    def clear_completed(self) -> None:
        with self._lock:
            removed_ids = self.db.clear_completed_downloads()
            candidate_refs: list[str] = []
            for did in removed_ids:
                removed = self._items.pop(did, None)
                if removed and (removed.resolved_url or "").startswith("torrent-file://"):
                    candidate_refs.append(removed.resolved_url[len("torrent-file://") :])
            still_in_use: set[str] = set()
            if candidate_refs:
                still_in_use = {
                    it.resolved_url[len("torrent-file://") :]
                    for it in self._items.values()
                    if (it.resolved_url or "").startswith("torrent-file://")
                }
            refs_to_unlink = [ref for ref in set(candidate_refs) if ref and ref not in still_in_use]
        for ref in refs_to_unlink:
            try:
                _safe_unlink(ref)
            except OSError:
                pass
        self._emit_update(force=True)

    def shutdown(self) -> None:
        self._stop_manager.set()
        self._scheduler_wake.set()
        if self._scheduler_thread.is_alive():
            self._scheduler_thread.join(timeout=1.0)
        self.pause_all()
        with self._lock:
            procs = [p for bucket in self._active_extract_procs.values() for p in bucket]
            threads = list(self._active_threads.values()) + list(self._extra_threads)
        for proc in procs:
            if os.name == "nt":
                self._kill_process_tree(proc)
            else:
                if not _signal_process_group(proc, signal.SIGTERM):
                    try:
                        proc.terminate()
                    except Exception:
                        pass
        deadline = time.monotonic() + 2.5
        for t in threads:
            if t is threading.current_thread():
                continue
            rem = max(0.05, deadline - time.monotonic())
            if rem <= 0.05 and not t.is_alive():
                continue
            t.join(timeout=rem)
        proc_deadline = time.monotonic() + 1.0
        accepts_term_kw = callable_accepts_kwarg(self._kill_process_tree, "term_timeout")
        for proc in procs:
            if accepts_term_kw:
                rem_term = max(0.05, proc_deadline - time.monotonic())
                self._kill_process_tree(proc, term_timeout=rem_term, kill_timeout=0.3)
            else:
                self._kill_process_tree(proc)
        with self._backend_lock:
            self.torrent_rpc.shutdown()
        rec_proc = self._reconnect_proc
        if rec_proc is not None:
            self._kill_process_tree(rec_proc)
        self.proxies.shutdown()

    def _redact_err(self, text: Any, extra_pw: str = "") -> str:
        raw = str(text or "")
        if not raw:
            return ""
        extras: list[str] = []
        if extra_pw:
            extras.append(extra_pw)
        deb_key = str(getattr(self.settings, "debrid_api_key", "") or "").strip()
        if deb_key:
            extras.append(deb_key)
        step1 = redact_proxy_secrets(raw, extras or None)
        return self.proxies.redact_error(step1)

    def _is_debrid_item(self, item: DownloadItem) -> bool:
        if item.quality_label == "Debrid Direct":
            return True
        if item.quality_label == "Captured" and str(item.route_id or "direct").strip() != "direct":
            return False
        # Require an actually configured Debrid provider + API key so an unconfigured user under always_proxy
        # cannot accidentally bypass the proxy on a pasted Debrid CDN URL!
        prov = str(getattr(self.settings, "debrid_provider", "none") or "none").strip().lower()
        key = str(getattr(self.settings, "debrid_api_key", "") or "").strip()
        if prov == "none" or not key:
            return False
        return is_debrid_cdn_url(item.resolved_url or "")

    def _safe_reconnect_eligible(self, q_hk: str, raw_url: str) -> bool:
        """Safe-Gated Reconnect is allowed only when enabled+configured, IP-scoped, and NOT under always_proxy."""
        cur_proxy_mode = str(getattr(self.settings, "proxy_mode", "off") or "off").strip().lower()
        return (
            cur_proxy_mode != "always_proxy"
            and bool(getattr(self.settings, "reconnect_enabled", False))
            and bool(str(getattr(self.settings, "reconnect_command", "") or "").strip())
            and is_ip_scoped_quota_host(q_hk, raw_url)
        )

    def _reconnect_and_reset_item(
        self,
        download_id: str,
        q_hk: str,
        raw_url: str,
        engine: str,
        is_debrid_item: bool,
        tried_routes: set[str],
        worker_should_stop: Callable[[], bool],
    ) -> bool:
        """Run Safe-Gated Reconnect; on success clear direct cooldowns and reset IP-bound item state (True = retry)."""
        rec_res = self._try_safe_reconnect(
            trigger_download_id=download_id,
            host_key=q_hk,
            should_stop=worker_should_stop,
        )
        if worker_should_stop():
            raise _DownloadPaused()
        if not rec_res.get("ok"):
            return False
        inv_fn = getattr(self.proxies, "invalidate_local_ip_cache", None)
        if callable(inv_fn):
            inv_fn()
        for d_rid in ("direct", *DUAL_STACK_DIRECT_IDS):
            self.quotas.clear_cooldown(q_hk, route_id=d_rid)
            tried_routes.discard(d_rid)
        non_ip_locked = (q_hk in ("mega", "pixeldrain")) or (engine == "mega")
        if not non_ip_locked:
            stale_part_r: Path | None = None
            with self._lock:
                it_rc = self._items.get(download_id)
                if it_rc is not None:
                    if it_rc.resolved_url and not it_rc.resolved_url.startswith(("mega-node://", "torrent-")):
                        it_rc.etag = ""
                        it_rc.last_modified = ""
                        if it_rc.quality_label != "Captured" and (is_file_host(raw_url) or is_debrid_item):
                            it_rc.resolved_url = ""
                    if it_rc.chunks:
                        it_rc.supports_range = True
                    if not it_rc.supports_range and not it_rc.chunks:
                        stale_part_r = self._active_part_paths.get(download_id) or (
                            Path(it_rc.save_dir) / f"{it_rc.filename}.aetherpart"
                        )
                        it_rc.downloaded_bytes = 0
                        it_rc.chunks = []
                    self.db.upsert_download(it_rc)
            if stale_part_r is not None and _fs_exists(stale_part_r):
                try:
                    _safe_unlink(stale_part_r)
                except OSError:
                    pass
        return True

    def _earliest_item_cooldown(self, item: DownloadItem) -> float:
        eff_hk = (
            item.host_key
            or host_key_from_url(item.url)
            or host_key_from_url(item.resolved_url or "")
        ).strip().lower()
        if not eff_hk:
            return 0.0
        cands = self.proxies.candidate_route_ids(
            self.settings,
            eff_hk,
            url=item.url,
            target_url=self._target_url_for_item(item),
            is_debrid=self._is_debrid_item(item),
            allow_dns_lookup=False,
        )
        if not cands:
            now = time.time()
            return float(item.quota_reset_at) if float(item.quota_reset_at or 0.0) > now else 0.0
        return self.quotas.get_earliest_cooldown(eff_hk, cands)

    def _scheduler_loop(self) -> None:
        last_sample = time.monotonic()
        last_quota_recheck = 0.0
        last_ds_prewarm = time.monotonic()
        startup_prewarm_pending = bool(self._items)
        last_proxy_gen = self.proxies.state_generation()
        while not self._stop_manager.is_set():
            started_any = False
            reconciled_any = False
            has_active = False
            graph_draining = False
            try:
                now_pre_mono = time.monotonic()
                if startup_prewarm_pending or (now_pre_mono - last_ds_prewarm) >= 1.0:
                    startup_prewarm_pending = False
                    last_ds_prewarm = now_pre_mono
                    self._prewarm_dual_stack_for_paused()
                with self._lock:
                    finished = [did for did, t in self._active_threads.items() if not t.is_alive()]
                    for did in finished:
                        self._active_threads.pop(did, None)
                        self._pause_flags.pop(did, None)
                        self._cancel_flags.pop(did, None)

                    # Reconcile proxy route changes/quarantine expiries and auto-resume eligible quota-paused items
                    now_wall = time.time()
                    now_mono = time.monotonic()
                    cur_proxy_gen = self.proxies.state_generation(now=now_wall)
                    proxy_gen_changed = cur_proxy_gen != last_proxy_gen
                    if proxy_gen_changed:
                        last_proxy_gen = cur_proxy_gen

                    has_expired_timer = any(
                        it.status == "paused" and 0.0 < it.quota_reset_at <= now_wall
                        for it in self._items.values()
                    )
                    has_any_quota_paused = has_expired_timer or any(
                        it.status == "paused" and it.quota_reset_at > 0.0
                        for it in self._items.values()
                    )
                    if proxy_gen_changed or has_expired_timer or (
                        has_any_quota_paused and (now_mono - last_quota_recheck) >= 1.0
                    ):
                        last_quota_recheck = now_mono
                        changed_q = self._reconcile_proxy_routes_locked(
                            now_wall=now_wall,
                            reconcile_routes=proxy_gen_changed,
                        )
                        if changed_q:
                            reconciled_any = True
                            if any(it.status == "queued" for it in changed_q):
                                started_any = True

                    # Count only active downloads (not seeding torrents or post-download extractions) against slots
                    active_count = sum(
                        1
                        for did in self._active_threads
                        if (it_a := self._items.get(did)) is not None and it_a.status not in ("seeding", "extracting")
                    )
                    slots = max(0, self.settings.max_concurrent - active_count)
                    if not self._reconnect_pending:
                        forced_ready = [
                            self._items[fid]
                            for fid in list(self._force_queued_ids)
                            if fid in self._items
                            and self._items[fid].status == "queued"
                            and fid not in self._active_threads
                        ]
                        for fid in list(self._force_queued_ids):
                            it_f = self._items.get(fid)
                            if it_f is None or it_f.status != "queued":
                                self._force_queued_ids.discard(fid)
                        to_launch: list[DownloadItem] = list(forced_ready)
                        forced_ids_set = {it.id for it in forced_ready}
                        if slots > 0:
                            queued = sorted(
                                (
                                    i
                                    for i in self._items.values()
                                    if i.status == "queued"
                                    and i.id not in self._active_threads
                                    and i.id not in forced_ids_set
                                    and not (i.host_key and self._earliest_item_cooldown(i) > 0.0)
                                ),
                                key=lambda x: (-x.priority, x.created_at),
                            )
                            to_launch.extend(queued[:slots])
                        started_items: list[DownloadItem] = []
                        for item in to_launch:
                            self._force_queued_ids.discard(item.id)
                            pause_ev = threading.Event()
                            cancel_ev = threading.Event()
                            self._pause_flags[item.id] = pause_ev
                            self._cancel_flags[item.id] = cancel_ev
                            item.status = "downloading"
                            item.error = ""
                            item.quota_reset_at = 0.0
                            started_items.append(item)
                            worker = threading.Thread(
                                target=self._run_worker,
                                args=(item.id, pause_ev, cancel_ev),
                                name=f"aether-dl-{item.id}",
                                daemon=True,
                            )
                            self._active_threads[item.id] = worker
                            worker.start()
                            started_any = True
                        if started_items:
                            self.db.upsert_downloads_batch(started_items)

                    now = time.monotonic()
                    if now - last_sample >= 0.5:
                        last_sample = now
                        # Decay stalled transfer speeds to 0 after 2.5s without progress
                        for did, item in self._items.items():
                            if (
                                item.status == "downloading"
                                and item.engine in ("http", "mega", "ftp", "ytdlp", "webkit")
                                and item.speed_bps > 0.0
                            ):
                                last_p = self._last_progress_ts.get(did, 0.0)
                                if last_p > 0.0 and (now - last_p) >= 2.5:
                                    item.speed_bps = 0.0
                                    item.eta_seconds = 0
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

                if started_any or reconciled_any or has_active or graph_draining:
                    self._emit_update(force=started_any or reconciled_any)
            except Exception:
                # Never allow a transient SQLite/runtime error to kill the scheduler thread
                pass
            self._scheduler_wake.wait(timeout=0.25)
            self._scheduler_wake.clear()

    @staticmethod
    def _is_target_addr_family_error(exc: BaseException) -> bool:
        cur: BaseException | None = exc
        visited: set[int] = set()
        while cur is not None and id(cur) not in visited:
            visited.add(id(cur))
            if isinstance(cur, socket.gaierror):
                return True
            cur = cur.__cause__ or cur.__context__
        msg_low = str(exc or "").lower()
        return any(
            marker in msg_low
            for marker in (
                "address family for hostname not supported",
                "address family not supported",
                "no address associated with hostname",
                "name or service not known",
                "nodename nor servname provided",
                "getaddrinfo failed",
                "no data record of requested type",
            )
        )

    @staticmethod
    def _is_proxy_transport_error(exc: Exception, *, made_progress: bool) -> bool:
        if isinstance(exc, httpx.ProxyError):
            return True
        if made_progress:
            return False
        if isinstance(exc, (httpx.ConnectError, httpx.ConnectTimeout)):
            return True
        msg_low = str(exc or "").lower()
        return any(
            marker in msg_low
            for marker in (
                "proxyerror",
                "407 proxy",
                "proxy authentication",
                "unable to connect to proxy",
                "socks5",
                "socks",
                "connection refused",
                "[errno 111]",
                "connect timeout",
                "network error:",
            )
        )

    def _call_resolve_file_host(
        self,
        target_url: str,
        *,
        cookie_jar: Any,
        proxy_url: str | None,
        local_address: str | None = None,
        fallback_host_key: str = "",
    ) -> list[Any] | None:
        resolve_fn = get_resolve_file_host_fn()
        bypass_debrid = bool(getattr(self.settings, "proxy_bypass_debrid", True))
        kw: dict[str, Any] = {}
        for opt_k, opt_v in (
            ("debrid_provider", self.settings.debrid_provider),
            ("debrid_api_key", self.settings.debrid_api_key),
            ("cookies", cookie_jar),
            ("proxy_url", proxy_url),
            ("raise_on_cooldown", True),
        ):
            if callable_accepts_kwarg(resolve_fn, opt_k):
                kw[opt_k] = opt_v
        if not bypass_debrid and callable_accepts_kwarg(resolve_fn, "proxy_bypass_debrid"):
            kw["proxy_bypass_debrid"] = False
        if local_address and callable_accepts_kwarg(resolve_fn, "local_address"):
            kw["local_address"] = local_address
        try:
            return resolve_fn(target_url, **kw)
        except HostCooldownDetected as hcd:
            hk = hcd.host_key or fallback_host_key or host_key_from_url(target_url) or "http"
            raise _QuotaCooldownError(hcd.wait_seconds, hk, hcd.message, exact=hcd.exact) from hcd

    def _pause_item_on_quota(
        self,
        download_id: str,
        pause_ev: threading.Event,
        cancel_ev: threading.Event,
        q_hk: str,
        reset_ts: float,
        clean_msg: str,
        raw_url: str,
        is_debrid_item: bool,
        *,
        target_url: str = "",
    ) -> None:
        self._signal_preintercept_verdict(download_id, True, "quota")
        cand_ids = self.proxies.candidate_route_ids(
            self.settings,
            q_hk,
            url=raw_url,
            target_url=target_url or raw_url,
            is_debrid=is_debrid_item,
        )
        earliest_ts = self.quotas.get_earliest_cooldown(q_hk, cand_ids) or reset_ts
        notify_payload: tuple[str, str] | None = None
        with self._lock:
            item = self._items.get(download_id)
            if item and not cancel_ev.is_set() and self._pause_flags.get(download_id) is pause_ev:
                item.status = "paused"
                item.speed_bps = 0.0
                item.upload_bps = 0.0
                item.eta_seconds = 0
                item.quota_reset_at = earliest_ts
                if q_hk and not item.host_key:
                    item.host_key = q_hk
                item.error = clean_msg[:300]
                self.db.upsert_download(item)
                if self._on_notify and self.settings.notifications:
                    notify_payload = ("Host Quota Reached", f"{item.filename}: {item.error}")
        if notify_payload is not None and self._on_notify:
            self._on_notify(*notify_payload)
        self._emit_update(force=True)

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
            initial_route_id = str(item.route_id or "direct").strip() or "direct"
            worker_save_dir = str(item.save_dir or "")

        # Auto-detect protocol if legacy row had engine='http'
        low_url = raw_url.lower()
        if low_url.startswith("data:"):
            engine = "data"
        elif low_url.startswith(("ftp://", "ftps://")):
            engine = "ftp"
        elif low_url.startswith("magnet:"):
            engine = "torrent"

        def worker_should_stop() -> bool:
            return pause_ev.is_set() or cancel_ev.is_set() or self._stop_manager.is_set()

        supports_proxy_routing = engine in ("mega", "ytdlp") or engine not in ("data", "ftp", "torrent")
        tried_routes: set[str] = set()
        rotating_earliest_cooldown: dict[tuple[str, str], tuple[float, float, bool, str]] = {}
        route_hops = 0
        reconnect_attempts = 0
        last_quota_state: tuple[_QuotaCooldownError, str, float, str] | None = None
        current_route = RouteSpec.direct()
        final_path: Path | None = None

        try:
            if not supports_proxy_routing:
                if engine in ("ftp", "torrent") and self.proxies.is_always_proxy_required(
                    self.settings, url=raw_url
                ):
                    proto_lbl = "FTP/FTPS" if engine == "ftp" else "BitTorrent"
                    raise NoHealthyProxyError(
                        f"Always-Proxy mode blocks direct {proto_lbl} transfers to prevent real-IP leaks. "
                        "Switch Proxy Mode to Auto-Rotate or Off (or exclude this host in Proxy Hosts Filter)."
                    )
                with self._lock:
                    it_d = self._items.get(download_id)
                    if it_d and (it_d.route_id != "direct" or it_d.route_label != ""):
                        it_d.route_id = "direct"
                        it_d.route_label = ""
                        self.db.upsert_download(it_d)
                if engine == "data":
                    final_path = self._download_data_uri(download_id, pause_ev, cancel_ev)
                elif engine == "ftp":
                    final_path = self._download_ftp(download_id, pause_ev, cancel_ev)
                else:
                    final_path = self._download_torrent(download_id, pause_ev, cancel_ev)
            else:
                while True:
                    if cancel_ev.is_set():
                        raise _DownloadCancelled()
                    if pause_ev.is_set() or self._stop_manager.is_set():
                        raise _DownloadPaused()

                    with self._lock:
                        it_cur = self._items.get(download_id)
                        if not it_cur:
                            return
                        is_debrid_item = self._is_debrid_item(it_cur)
                        is_captured = it_cur.quality_label == "Captured"
                        eff_hk = (
                            ""
                            if is_debrid_item
                            else (
                                it_cur.host_key
                                or host_key_from_url(it_cur.url)
                                or host_key_from_url(it_cur.resolved_url or "")
                            )
                        )
                        bytes_before = int(it_cur.downloaded_bytes or 0)
                        cur_fname = it_cur.filename
                        cur_target_url = self._target_url_for_item(it_cur)

                    sticky_pref = route_hops == 0 and is_captured
                    pref_rid = (
                        initial_route_id
                        if (route_hops == 0 and (is_captured or initial_route_id != "direct"))
                        else ""
                    )
                    prev_route_id = current_route.route_id
                    try:
                        current_route = self.proxies.select_route(
                            self.settings,
                            host_key=eff_hk,
                            url=raw_url,
                            target_url=cur_target_url,
                            is_debrid=is_debrid_item,
                            exclude_routes=tried_routes,
                            preferred_route_id=pref_rid,
                            allow_direct_fallback=(False if "direct" in tried_routes else None),
                            sticky_preferred=sticky_pref,
                        )
                    except NoHealthyProxyError as nhp_exc:
                        if last_quota_state is not None:
                            _lq_exc, lq_hk, lq_reset, lq_msg = last_quota_state
                            # If Direct hit quota and every failover proxy became unavailable, try safe reconnect first
                            if reconnect_attempts < 1 and self._safe_reconnect_eligible(lq_hk, raw_url):
                                reconnect_attempts += 1
                                if self._reconnect_and_reset_item(
                                    download_id, lq_hk, raw_url, engine, is_debrid_item, tried_routes, worker_should_stop
                                ):
                                    last_quota_state = None
                                    continue
                            self._pause_item_on_quota(
                                download_id,
                                pause_ev,
                                cancel_ev,
                                lq_hk,
                                lq_reset,
                                lq_msg,
                                raw_url,
                                is_debrid_item,
                            )
                            return
                        if eff_hk:
                            cands = self.proxies.candidate_route_ids(
                                self.settings,
                                eff_hk,
                                url=raw_url,
                                target_url=cur_target_url,
                                is_debrid=is_debrid_item,
                            )
                            if cands:
                                earliest_cd = self.quotas.get_earliest_cooldown(eff_hk, cands)
                                if earliest_cd > time.time():
                                    self._pause_item_on_quota(
                                        download_id,
                                        pause_ev,
                                        cancel_ev,
                                        eff_hk,
                                        earliest_cd,
                                        self._redact_err(nhp_exc),
                                        raw_url,
                                        is_debrid_item,
                                    )
                                    return
                        raise
                    new_label = "" if current_route.route_id == "direct" else current_route.label

                    route_changed = False
                    with self._lock:
                        it_upd = self._items.get(download_id)
                        if it_upd and (it_upd.route_id != current_route.route_id or it_upd.route_label != new_label):
                            it_upd.route_id = current_route.route_id
                            it_upd.route_label = new_label
                            self.db.upsert_download(it_upd)
                            route_changed = True
                    if route_changed:
                        self._emit_update(force=True)
                    if route_hops > 0 and current_route.route_id != prev_route_id and self._on_toast:
                        disp_target = new_label or (
                            "Direct connection" if current_route.is_direct else current_route.redacted_url
                        )
                        try:
                            self._on_toast(
                                "Switched Network Route",
                                f"{cur_fname}: continuing via {self._redact_err(disp_target, current_route.password)}",
                                "info",
                            )
                        except Exception:
                            pass

                    try:
                        p_kw: dict[str, Any] = {}
                        if current_route.proxy_url is not None:
                            p_kw["proxy_url"] = current_route.proxy_url
                        if getattr(current_route, "local_address", ""):
                            p_kw["local_address"] = current_route.local_address
                        # Resolve supported route kwargs upfront: an internal TypeError must never trigger an
                        # unproxied retry, and proxy_url is never dropped (filter_supported_kwargs raises instead).
                        if engine == "mega":
                            final_path = self._download_mega(
                                download_id,
                                pause_ev,
                                cancel_ev,
                                **filter_supported_kwargs(self._download_mega, p_kw),
                            )
                        elif engine == "ytdlp":
                            if _get_yt_dlp() is None:
                                raise _PermanentHttpError(
                                    "yt-dlp is not installed — install yt-dlp to download this media link"
                                )
                            final_path = self._download_ytdlp(
                                download_id,
                                pause_ev,
                                cancel_ev,
                                **filter_supported_kwargs(self._download_ytdlp, p_kw),
                            )
                        else:
                            try:
                                final_path = self._download_http(
                                    download_id,
                                    pause_ev,
                                    cancel_ev,
                                    **filter_supported_kwargs(self._download_http, p_kw),
                                )
                            except _PermanentHttpError as pexc:
                                if engine == "webkit":
                                    raise RuntimeError(
                                        "Temporary browser download link expired — click 'Verify in App' to re-capture."
                                    ) from pexc
                                raise

                        if current_route.route_id != "direct":
                            self.proxies.report_route_success(current_route.route_id)
                        break

                    except (_DownloadCancelled, _DownloadPaused, _InsufficientDiskSpaceError):
                        raise

                    except _QuotaCooldownError as qexc:
                        q_hk = (qexc.host_key or eff_hk or host_key_from_url(raw_url) or "http").strip().lower()
                        clean_qmsg = self._redact_err(qexc, current_route.password)
                        reset_ts = self.quotas.set_cooldown(
                            q_hk,
                            qexc.wait_seconds,
                            reason=clean_qmsg,
                            exact=qexc.exact,
                            route_id=current_route.route_id,
                        )
                        last_quota_state = (qexc, q_hk, reset_ts, clean_qmsg)
                        tried_routes.add(current_route.route_id)
                        route_hops += 1

                        base_pid = base_proxy_id(current_route.route_id)
                        is_rot_circuit = not current_route.is_direct and "#" in current_route.route_id
                        if not current_route.is_direct and not is_rot_circuit:
                            tried_routes.add(base_pid)
                        elif is_rot_circuit:
                            prev_rot = rotating_earliest_cooldown.get((q_hk, base_pid))
                            if prev_rot is None or reset_ts < prev_rot[0]:
                                rotating_earliest_cooldown[(q_hk, base_pid)] = (
                                    reset_ts,
                                    float(qexc.wait_seconds),
                                    bool(qexc.exact),
                                    clean_qmsg,
                                )
                            rot_attempts = sum(
                                1 for r in tried_routes if r == base_pid or r.startswith(f"{base_pid}#")
                            )
                            max_rot = max(1, int(getattr(self.proxies, "max_rotating_attempts_per_proxy", 4) or 4))
                            if rot_attempts >= max_rot or route_hops > MAX_ROUTE_FAILOVER_HOPS:
                                tried_routes.add(base_pid)
                                min_reset, min_wait, min_exact, min_msg = rotating_earliest_cooldown[(q_hk, base_pid)]
                                rem_wait = max(5.0, min(min_wait, max(5.0, min_reset - time.time())))
                                base_reset_ts = self.quotas.set_cooldown(
                                    q_hk,
                                    rem_wait,
                                    reason=min_msg,
                                    exact=min_exact,
                                    route_id=base_pid,
                                )
                                reset_ts = base_reset_ts
                                last_quota_state = (qexc, q_hk, base_reset_ts, min_msg)

                        if worker_should_stop():
                            raise _DownloadPaused()

                        non_ip_locked = (q_hk in ("mega", "pixeldrain")) or (engine == "mega")
                        post_hop_target_url = (
                            ""
                            if (not non_ip_locked and not is_captured and (is_file_host(raw_url) or is_debrid_item))
                            else cur_target_url
                        )
                        can_hop = route_hops <= MAX_ROUTE_FAILOVER_HOPS and self.proxies.has_alternate_route(
                            self.settings,
                            q_hk,
                            tried_routes,
                            url=raw_url,
                            target_url=post_hop_target_url,
                            is_debrid=is_debrid_item,
                        )
                        if not can_hop and is_rot_circuit and base_pid not in tried_routes:
                            tried_routes.add(base_pid)
                            min_reset, min_wait, min_exact, min_msg = rotating_earliest_cooldown[(q_hk, base_pid)]
                            rem_wait = max(5.0, min(min_wait, max(5.0, min_reset - time.time())))
                            base_reset_ts = self.quotas.set_cooldown(
                                q_hk,
                                rem_wait,
                                reason=min_msg,
                                exact=min_exact,
                                route_id=base_pid,
                            )
                            reset_ts = base_reset_ts
                            last_quota_state = (qexc, q_hk, base_reset_ts, min_msg)

                        if can_hop:
                            # Prepare item state for seamless failover to next route
                            if not non_ip_locked:
                                stale_part: Path | None = None
                                with self._lock:
                                    it_rot = self._items.get(download_id)
                                    if it_rot is not None:
                                        if it_rot.resolved_url and not it_rot.resolved_url.startswith(("mega-node://", "torrent-")):
                                            it_rot.etag = ""
                                            it_rot.last_modified = ""
                                            if it_rot.quality_label != "Captured" and (
                                                is_file_host(raw_url) or is_debrid_item
                                            ):
                                                it_rot.resolved_url = ""
                                        if it_rot.chunks:
                                            it_rot.supports_range = True
                                        if not it_rot.supports_range and not it_rot.chunks:
                                            stale_part = self._active_part_paths.get(download_id) or (
                                                Path(it_rot.save_dir) / f"{it_rot.filename}.aetherpart"
                                            )
                                            it_rot.downloaded_bytes = 0
                                            it_rot.chunks = []
                                        self.db.upsert_download(it_rot)
                                if stale_part is not None and _fs_exists(stale_part):
                                    try:
                                        _safe_unlink(stale_part)
                                    except OSError:
                                        pass
                            continue

                        # All proxy routes exhausted -> try Safe-Gated Reconnect if enabled, IP-scoped, & NOT always_proxy
                        if reconnect_attempts < 1 and self._safe_reconnect_eligible(q_hk, raw_url):
                            reconnect_attempts += 1
                            if self._reconnect_and_reset_item(
                                download_id, q_hk, raw_url, engine, is_debrid_item, tried_routes, worker_should_stop
                            ):
                                last_quota_state = None
                                continue

                        self._pause_item_on_quota(
                            download_id,
                            pause_ev,
                            cancel_ev,
                            q_hk,
                            reset_ts,
                            clean_qmsg,
                            raw_url,
                            is_debrid_item,
                            target_url=cur_target_url,
                        )
                        return

                    except Exception as t_exc:
                        if cancel_ev.is_set():
                            raise _DownloadCancelled()
                        if pause_ev.is_set() or self._stop_manager.is_set():
                            raise _DownloadPaused()
                        with self._lock:
                            it_after = self._items.get(download_id)
                            bytes_now = int(it_after.downloaded_bytes or 0) if it_after else bytes_before
                        made_progress = bytes_now > bytes_before
                        is_ds_addr_err = (
                            current_route.route_id in DUAL_STACK_DIRECT_IDS
                            and self._is_target_addr_family_error(t_exc)
                        )
                        if current_route.route_id != "direct" and (
                            is_ds_addr_err
                            or self._is_proxy_transport_error(t_exc, made_progress=made_progress)
                        ):
                            if not is_ds_addr_err:
                                self.proxies.report_route_failure(
                                    current_route.route_id,
                                    self._redact_err(t_exc, current_route.password),
                                )
                            base_pid = base_proxy_id(current_route.route_id)
                            tried_routes.add(current_route.route_id)
                            tried_routes.add(base_pid)
                            route_hops += 1
                            if is_ds_addr_err:
                                # Exclude the broken address family for as long as Direct stays cooled down, so quota
                                # reconciliation never re-wakes the item into the same gaierror (1s wake/crash loop).
                                ds_hk = last_quota_state[1] if last_quota_state is not None else eff_hk
                                if ds_hk:
                                    ds_until = max(
                                        self.quotas.get_active_cooldown(ds_hk, "direct"),
                                        float(last_quota_state[2]) if last_quota_state is not None else 0.0,
                                    )
                                    if ds_until > time.time():
                                        self.quotas.set_cooldown(
                                            ds_hk,
                                            max(5.0, ds_until - time.time()),
                                            reason=(last_quota_state[3] if last_quota_state is not None else "")
                                            or "Address family unreachable for this host",
                                            exact=bool(getattr(last_quota_state[0], "exact", False)) if last_quota_state is not None else False,
                                            route_id=current_route.route_id,
                                        )

                            post_err_target_url = (
                                ""
                                if (not made_progress and not is_captured and is_file_host(raw_url))
                                else cur_target_url
                            )
                            has_proxy_alt = route_hops <= MAX_ROUTE_FAILOVER_HOPS and self.proxies.has_alternate_route(
                                self.settings,
                                eff_hk,
                                tried_routes,
                                url=raw_url,
                                target_url=post_err_target_url,
                                is_debrid=is_debrid_item,
                            )
                            cur_mode = str(getattr(self.settings, "proxy_mode", "off") or "off").strip().lower()
                            direct_untried_ok = (
                                cur_mode in ("off", "auto_rotate")
                                and "direct" not in tried_routes
                                and (not eff_hk or self.quotas.get_active_cooldown(eff_hk, "direct") <= time.time())
                            )
                            if has_proxy_alt or (route_hops <= MAX_ROUTE_FAILOVER_HOPS and direct_untried_ok):
                                with self._lock:
                                    it_pf = self._items.get(download_id)
                                    if (
                                        it_pf is not None
                                        and not made_progress
                                        and it_pf.quality_label != "Captured"
                                        and is_file_host(raw_url)
                                        and it_pf.resolved_url
                                        and not it_pf.resolved_url.startswith(("mega-node://", "torrent-"))
                                    ):
                                        it_pf.resolved_url = ""
                                        self.db.upsert_download(it_pf)
                                continue

                            # If Direct earlier hit quota and the failover route (proxy or IPv6) failed, allow safe
                            # reconnect once before pausing on quota.
                            if last_quota_state is not None:
                                _lq_exc, lq_hk, lq_reset, lq_msg = last_quota_state
                                if (
                                    reconnect_attempts < 1
                                    and self._safe_reconnect_eligible(lq_hk, raw_url)
                                ):
                                    reconnect_attempts += 1
                                    if self._reconnect_and_reset_item(
                                        download_id, lq_hk, raw_url, engine, is_debrid_item, tried_routes, worker_should_stop
                                    ):
                                        if is_ds_addr_err:
                                            tried_routes.add(current_route.route_id)  # keep the broken family excluded
                                        last_quota_state = None
                                        continue
                                self._pause_item_on_quota(
                                    download_id,
                                    pause_ev,
                                    cancel_ev,
                                    lq_hk,
                                    lq_reset,
                                    lq_msg,
                                    raw_url,
                                    is_debrid_item,
                                )
                                return
                        raise

            if cancel_ev.is_set():
                # remove(delete_file=True) may race the final .aetherpart -> target rename; never orphan the file
                self._discard_cancelled_output(download_id, final_path, worker_save_dir)
                return
            torrent_completed = engine == "torrent"
            # A pause/shutdown racing the final `.aetherpart -> target` promotion must not mark the already-promoted
            # file paused (resume would re-download it as a duplicate "name (1).ext").
            promoted_output = bool(
                final_path is not None
                and not str(final_path).endswith(".aetherpart")
                and _fs_exists(final_path)
            )
            if (pause_ev.is_set() or self._stop_manager.is_set()) and not torrent_completed and not promoted_output:
                raise _DownloadPaused()

            # Optional archive auto-extraction (multi-part aware, atomic sibling claim, non-fatal if extraction fails)
            extract_warning = ""
            extract_targets: list[Path] = []
            extract_set_key = ""
            check_enc_path: Path | None = None
            extracted_ok = False
            last_extracted_dir = ""
            skip_extract_for_shutdown = self._stop_manager.is_set()
            with self._lock:
                self._downloaded_ready_ids.add(download_id)
                item = self._items.get(download_id)
                do_extract = bool(item and item.auto_extract) and not skip_extract_for_shutdown
                item_save_dir = item.save_dir if item else ""
                sibling_names_dir = (
                    {it.filename or "" for it in self._items.values() if it.save_dir == item_save_dir}
                    if do_extract
                    else set()
                )
                if do_extract and final_path and _fs_is_file(final_path) and _is_extractable_archive_name(final_path.name):
                    split_info = self._split_set_key_for_name(final_path.name, final_path.parent, sibling_names_dir)
                    if split_info is None:
                        set_k = str(final_path.resolve())
                        if set_k not in self._extracting_sets:
                            self._extracting_sets.add(set_k)
                            extract_set_key = set_k
                            extract_targets = [final_path]
                    else:
                        set_k = f"{final_path.parent.resolve()}::{split_info[0]}"
                        cand_v1 = self._find_ready_multipart_volume1(final_path, exclude_download_id=download_id)
                        if cand_v1 is not None and set_k not in self._extracting_sets:
                            self._extracting_sets.add(set_k)
                            extract_set_key = set_k
                            extract_targets = [cand_v1]
                elif do_extract and final_path and _fs_is_dir(final_path):
                    dir_targets = self._find_top_level_archives_in_dir(final_path)
                    if dir_targets:
                        set_k = f"dir::{final_path.resolve()}"
                        if set_k not in self._extracting_sets:
                            self._extracting_sets.add(set_k)
                            extract_set_key = set_k
                            extract_targets = dir_targets
                elif (
                    item
                    and not item.password_protected
                    and final_path
                    and _fs_is_file(final_path)
                    and _is_extractable_archive_name(final_path.name)
                ):
                    check_enc_path = final_path
            if check_enc_path is not None and not extract_targets:
                # Detect encryption on completed archives outside self._lock (disk/py7zr I/O)
                if detect_archive_file_encryption(check_enc_path) is True:
                    with self._lock:
                        it_enc0 = self._items.get(download_id)
                        if it_enc0 and not it_enc0.password_protected:
                            it_enc0.password_protected = True
            if extract_targets:
                with self._lock:
                    item = self._items.get(download_id)
                    if item and self._pause_flags.get(download_id) is pause_ev:
                        item.status = "extracting"
                        item.speed_bps = 0.0
                        item.eta_seconds = 0
                        self.db.upsert_download(item)
                self._emit_update(force=True)
                try:
                    for ext_target in extract_targets:
                        if cancel_ev.is_set():
                            raise _DownloadCancelled()
                        if self._stop_manager.is_set():
                            return
                        if detect_archive_file_encryption(ext_target) is True:
                            with self._lock:
                                it_enc = self._items.get(download_id)
                                if it_enc and not it_enc.password_protected:
                                    it_enc.password_protected = True
                                    self.db.upsert_download(it_enc)
                        first_pwds = self._candidate_passwords_for(download_id)
                        try:
                            res_dir = extract_archive(
                                ext_target,
                                passwords=first_pwds,
                                register_proc=lambda p: self._register_extract_proc(p, download_id),
                                unregister_proc=lambda p: self._unregister_extract_proc(p, download_id),
                                cancel_check=lambda: cancel_ev.is_set() or self._stop_manager.is_set(),
                            )
                            if res_dir is not None:
                                extracted_ok = True
                                last_extracted_dir = str(res_dir)
                        except _ArchivePasswordError:
                            retry_pwds = self._candidate_passwords_for(download_id)
                            if retry_pwds != first_pwds and retry_pwds:
                                res_dir = extract_archive(
                                    ext_target,
                                    passwords=retry_pwds,
                                    register_proc=lambda p: self._register_extract_proc(p, download_id),
                                    unregister_proc=lambda p: self._unregister_extract_proc(p, download_id),
                                    cancel_check=lambda: cancel_ev.is_set() or self._stop_manager.is_set(),
                                )
                                if res_dir is not None:
                                    extracted_ok = True
                                    last_extracted_dir = str(res_dir)
                            else:
                                raise
                except _DownloadCancelled:
                    if self._stop_manager.is_set():
                        # Leave status='extracting' in DB so next startup's _recover_interrupted warns honestly
                        return
                    raise
                except Exception as ext_exc:
                    if self._stop_manager.is_set():
                        # Leave status='extracting' in DB so next startup's _recover_interrupted warns honestly
                        return
                    if cancel_ev.is_set():
                        raise _DownloadCancelled() from ext_exc
                    if isinstance(ext_exc, _ArchivePasswordError):
                        with self._lock:
                            it_pw = self._items.get(download_id)
                            if it_pw:
                                it_pw.password_protected = True
                                self.db.upsert_download(it_pw)
                    extract_warning = f"Download saved, but extraction failed: {str(ext_exc)[:220]}"
                finally:
                    if extract_set_key:
                        with self._lock:
                            self._extracting_sets.discard(extract_set_key)

            if cancel_ev.is_set():
                raise _DownloadCancelled()

            with self._lock:
                item = self._items.get(download_id)
                if item and not cancel_ev.is_set() and self._pause_flags.get(download_id) is pause_ev:
                    item.status = "completed"
                    item.speed_bps = 0.0
                    item.upload_bps = 0.0
                    item.eta_seconds = 0
                    item.completed_at = time.time()
                    item.extra_headers = _scrub_cookie_header(item.extra_headers)
                    changed_done: list[DownloadItem] = []
                    if extracted_ok and not extract_warning:
                        item.error = ""
                        item.auto_extract = True
                        if last_extracted_dir:
                            item.extracted_dir = last_extracted_dir
                        changed_done.extend(
                            self._clear_sibling_archive_flags_locked(
                                extract_set_key,
                                exclude_id=download_id,
                                extracted_dir=last_extracted_dir,
                            )
                        )
                    elif extract_warning:
                        item.error = extract_warning
                    if final_path and _fs_is_file(final_path):
                        actual_size = _fs_stat(final_path).st_size
                        item.total_bytes = actual_size
                        item.downloaded_bytes = actual_size
                        item.filename = final_path.name
                    elif final_path and _fs_exists(final_path):
                        item.filename = final_path.name
                        if item.total_bytes > 0:
                            item.downloaded_bytes = item.total_bytes
                    changed_done.append(item)
                    self.db.upsert_downloads_batch(changed_done)
                    done_notify = (
                        ("Download Completed", f"{item.filename} is ready in {item.save_dir}")
                        if (self._on_notify and self.settings.notifications)
                        else None
                    )
                else:
                    done_notify = None
            if done_notify is not None and self._on_notify:
                self._on_notify(*done_notify)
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
            self._signal_preintercept_verdict(download_id, True, "quota")
            q_hk = (qexc.host_key or host_key_from_url(raw_url) or "http").strip().lower()
            clean_qmsg = self._redact_err(qexc, current_route.password)
            reset_ts = self.quotas.set_cooldown(
                q_hk,
                qexc.wait_seconds,
                reason=clean_qmsg,
                exact=qexc.exact,
                route_id=current_route.route_id,
            )
            self._pause_item_on_quota(
                download_id,
                pause_ev,
                cancel_ev,
                q_hk,
                reset_ts,
                clean_qmsg,
                raw_url,
                False,
            )

        except _DownloadCancelled:
            with self._lock:
                item = self._items.get(download_id)
                still_exists = item is not None
                tracked_parts: list[Path] = []
                for cand_tp in (
                    self._cancelled_parts.pop(download_id, None),
                    self._active_part_paths.pop(download_id, None),
                ):
                    if cand_tp is not None and cand_tp not in tracked_parts:
                        tracked_parts.append(cand_tp)
                tracked_yd_stems: list[tuple[Path, str]] = []
                for cand_ys in (
                    self._cancelled_ytdlp_stems.pop(download_id, None),
                    self._ytdlp_stems.pop(download_id, None),
                ):
                    if cand_ys is not None and cand_ys not in tracked_yd_stems:
                        tracked_yd_stems.append(cand_ys)
                if item is not None and item.status in ("downloading", "seeding") and self._pause_flags.get(download_id) is pause_ev:
                    item.status = "paused"
                    item.speed_bps = 0.0
                    item.upload_bps = 0.0
                    item.eta_seconds = 0
                    self.db.upsert_download(item)
            if not still_exists:
                # A Content-Disposition rename or postprocessor output may differ from initial item.filename: clean all
                self._discard_cancelled_output(download_id, final_path, worker_save_dir)
                self._unlink_cancelled_leftovers(tracked_parts, tracked_yd_stems)
            self._record_zero_if_idle()
            self._emit_update(force=True)
            return

        except Exception as exc:
            # If this item is an unverified Chromium pre-intercept candidate whose initial HTTP response
            # returned HTML or an HTTP error (e.g. fileq.net / Cloudflare TLS gate), silently hand control
            # back to the paused browser request so the 1st capture succeeds without leaving a Failed card.
            if self._signal_preintercept_verdict(download_id, False, str(exc)):
                with self._lock:
                    self._items.pop(download_id, None)
                    self._pause_flags.pop(download_id, None)
                    self._cancel_flags.pop(download_id, None)
                    self._ytdlp_stems.pop(download_id, None)
                    self._last_progress_ts.pop(download_id, None)
                    stale_part = self._active_part_paths.pop(download_id, None)
                try:
                    self.db.delete_download(download_id)
                except Exception:
                    pass
                if stale_part is not None and _fs_exists(stale_part):
                    try:
                        _safe_unlink(stale_part)
                    except OSError:
                        pass
                self._record_zero_if_idle()
                self._emit_update(force=True)
                return
            fail_notify: tuple[str, str] | None = None
            with self._lock:
                item = self._items.get(download_id)
                if item and not cancel_ev.is_set() and self._pause_flags.get(download_id) is pause_ev:
                    if pause_ev.is_set() or self._stop_manager.is_set():
                        if item.status != "queued":
                            item.status = "paused"
                            item.speed_bps = 0.0
                            item.upload_bps = 0.0
                            item.eta_seconds = 0
                            self.db.upsert_download(item)
                    else:
                        item.status = "failed"
                        item.speed_bps = 0.0
                        item.upload_bps = 0.0
                        item.eta_seconds = 0
                        item.error = self._redact_err(exc, current_route.password)[:300]
                        self.db.upsert_download(item)
                        if self._on_notify and self.settings.notifications:
                            fail_notify = ("Download Failed", f"{item.filename}: {item.error}")
            if fail_notify is not None and self._on_notify:
                self._on_notify(*fail_notify)
            self._record_zero_if_idle()
            self._emit_update(force=True)
        finally:
            self._signal_preintercept_verdict(download_id, False, "aborted")
            self._scheduler_wake.set()
            with self._lock:
                self._stop_seed_flags.pop(download_id, None)
                self._delete_on_cancel.discard(download_id)
                self._downloaded_ready_ids.discard(download_id)
                if self._pause_flags.get(download_id) is pause_ev:
                    self._active_part_paths.pop(download_id, None)
                    self._ytdlp_stems.pop(download_id, None)
                    self._last_progress_ts.pop(download_id, None)
                # Removed while live but exited via a non-_DownloadCancelled path: never leak the bookkeeping
                # (or leave late part files behind for an item that no longer exists)
                leftover_part = self._cancelled_parts.pop(download_id, None)
                leftover_stem = self._cancelled_ytdlp_stems.pop(download_id, None)
                item_gone = download_id not in self._items
                if leftover_part is not None and leftover_part in self._active_part_paths.values():
                    leftover_part = None  # re-claimed by a newer item: never delete its live part file
                if leftover_stem is not None and leftover_stem in self._ytdlp_stems.values():
                    leftover_stem = None
            if item_gone and (leftover_part is not None or leftover_stem is not None):
                self._unlink_cancelled_leftovers(
                    [leftover_part] if leftover_part is not None else [],
                    [leftover_stem] if leftover_stem is not None else [],
                )
            if engine == "torrent" and not self._stop_manager.is_set():
                # Complete any deferred BitTorrent backend switch now that this torrent stopped
                try:
                    self._sync_torrent_backend(exclude_id=download_id)
                except Exception:
                    pass
            self._record_zero_if_idle()

    @staticmethod
    def _unlink_cancelled_leftovers(parts: list[Path], yd_stems: list[tuple[Path, str]]) -> None:
        """Best-effort removal of `.aetherpart` files and yt-dlp `.part`/`.ytdl`/format fragments of a removed item."""
        for tracked_part in parts:
            if _fs_exists(tracked_part):
                try:
                    _safe_unlink(tracked_part)
                except OSError:
                    pass
        for yd_dir, yd_stem in yd_stems:
            try:
                for p in yd_dir.iterdir():
                    if _fs_is_file(p) and p.name.startswith(f"{yd_stem}.") and (
                        p.name.endswith((".part", ".ytdl")) or ".f" in p.name[len(yd_stem) :]
                    ):
                        _safe_unlink(p)
            except OSError:
                pass

    def _discard_cancelled_output(self, download_id: str, final_path: Path | None, save_dir: str) -> None:
        """Delete a just-finished output file when the item was removed with delete_file=True mid-finalization."""
        with self._lock:
            del_req = download_id in self._delete_on_cancel
            still_exists = download_id in self._items
            if final_path is not None:
                fp_low = os.path.normcase(final_path.name)
                fp_dir = os.path.normcase(str(final_path.parent))
                owned_by_other = any(
                    os.path.normcase(it.filename or "") == fp_low
                    and os.path.normcase(str(Path(it.save_dir))) == fp_dir
                    for it in self._items.values()
                )
            else:
                owned_by_other = True
        if not del_req or still_exists or owned_by_other or final_path is None:
            return
        try:
            if not _fs_exists(final_path) or final_path.name in ("", ".", ".."):
                return
            root_res = Path(save_dir).resolve() if save_dir else final_path.parent.resolve()
            tgt_res = final_path.resolve()
            if tgt_res == root_res or not tgt_res.is_relative_to(root_res):
                return
            if _fs_is_dir(final_path):
                _safe_rmtree(final_path)
            else:
                _safe_unlink(final_path)
        except OSError:
            pass

    def get_item_dict(self, download_id: str, *, for_ui: bool = False) -> dict[str, Any] | None:
        """Return a thread-safe serialized dictionary snapshot for `download_id`, or None if not found."""
        clean_id = str(download_id or "").strip()
        if not clean_id:
            return None
        with self._lock:
            item = self._items.get(clean_id)
            return item.to_dict(for_ui=for_ui) if item is not None else None

    def get_redownload_source(self, download_id: str) -> dict[str, Any]:
        """Return validated source metadata for `download_redownload` without exposing internal locks or maps."""
        clean_id = str(download_id or "").strip()
        with self._lock:
            src_obj = self._items.get(clean_id)
            if src_obj is None:
                raise ValueError("Download item not found")
            src = src_obj.to_dict(for_ui=False)
            src_snap = dataclasses.replace(src_obj)
            active_torrents = [
                dataclasses.replace(d)
                for d in self._items.values()
                if d.engine == "torrent"
                and d.status in ("downloading", "seeding", "queued", "paused", "extracting")
            ]
        if src["engine"] == "torrent":
            src_ih = self._torrent_infohash_for_item(src_snap)
            same_active = next(
                (
                    d
                    for d in active_torrents
                    if (src_ih and self._torrent_infohash_for_item(d) == src_ih)
                    or d.url == src["url"]
                    or (src.get("resolved_url") and d.resolved_url == src.get("resolved_url"))
                ),
                None,
            )
            if same_active is not None:
                raise RuntimeError(
                    "This torrent is already active or paused in your Downloads queue — resume or remove it first."
                )
        return src

    def find_item_dict_by_id_or_path(
        self,
        *,
        download_id: str = "",
        raw_path: str = "",
        default_dir: str = "",
    ) -> dict[str, Any] | None:
        """Look up a download item thread-safely by ID or resolved target path and return its serialized dict."""
        clean_id = str(download_id or "").strip()
        clean_raw = str(raw_path or "").strip()
        with self._lock:
            if clean_id:
                hit = self._items.get(clean_id)
                return hit.to_dict(for_ui=False) if hit is not None else None
            if clean_raw:
                cand_in = Path(clean_raw)
                fallback_dir = default_dir or self.settings.download_dir
                for d_it in self._items.values():
                    if not d_it.filename:
                        continue
                    d_base = Path(d_it.save_dir or fallback_dir)
                    d_target = d_base / d_it.filename
                    if cand_in == d_target or (
                        d_target.suffix.lower() == ".torrent" and cand_in == d_target.with_suffix("")
                    ):
                        return d_it.to_dict(for_ui=False)
        return None

    def record_capture_cooldown(
        self,
        download_id: str,
        *,
        host_key: str,
        quota_reset_at: float,
        error: str,
    ) -> bool:
        """Persist capture-reported host cooldown metadata onto `download_id` thread-safely."""
        clean_id = str(download_id or "").strip()
        if not clean_id:
            return False
        with self._lock:
            md = self._items.get(clean_id)
            if md is None:
                return False
            if not md.host_key and host_key:
                md.host_key = host_key
            if quota_reset_at > 0.0:
                md.quota_reset_at = quota_reset_at
            md.error = error
            try:
                self.db.upsert_download(md)
            except Exception:
                pass
            return True
