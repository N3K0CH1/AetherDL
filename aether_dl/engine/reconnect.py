# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Safe-gated external IP rotation / reconnect execution mixin for `DownloadManager`."""

from __future__ import annotations

import ipaddress
import os
import subprocess
import time
from typing import Any, Callable

import httpx

from ..fs_io import _kill_process_tree as _fs_kill_process_tree, _popen_session_kwargs
from ..models import DownloadItem
from ..net_utils import clear_network_caches
from ..proxy_manager import DUAL_STACK_DIRECT_IDS
from ..quotas import is_ip_scoped_quota_host
from .constants import RECONNECT_MIN_INTERVAL_SECONDS
from .hooks import make_http_client


class _ReconnectMixin:
    """Safe-gated IP rotation mixin pausing only resumable transfers and verifying external IP change."""

    def _probe_direct_ip(self, probe_url: str | None = None) -> str:
        """Query current direct exit IP bypassing all proxies and environment proxy variables."""
        explicit = str(probe_url or "").strip()
        if explicit:
            candidates = (explicit,)
        else:
            primary = str(self._ip_probe_url or "https://api.ipify.org?format=json").strip()
            candidates = (
                (primary,)
                if primary != "https://api.ipify.org?format=json"
                else (primary, "https://icanhazip.com", "https://ifconfig.me/ip")
            )
        for target in candidates:
            try:
                with make_http_client(
                    proxy_url=None,
                    target_url=target,
                    trust_env=False,
                    follow_redirects=True,
                    timeout=httpx.Timeout(6.0, connect=4.0),
                ) as client:
                    resp = client.get(target, headers={"Accept": "application/json, text/plain;q=0.9"})
                if resp.status_code >= 400:
                    continue
                try:
                    payload = resp.json()
                    if isinstance(payload, dict):
                        raw_ip = payload.get("ip") or payload.get("origin") or payload.get("query") or ""
                        clean_ip = str(raw_ip).split(",")[0].strip()[:64]
                        if clean_ip:
                            try:
                                return str(ipaddress.ip_address(clean_ip))
                            except ValueError:
                                pass
                except Exception:
                    pass
                txt = resp.text.strip().splitlines()[0].strip() if resp.text else ""
                if txt:
                    try:
                        return str(ipaddress.ip_address(txt))
                    except ValueError:
                        continue
            except Exception:
                continue
        return ""

    @staticmethod
    def _is_item_resumable_across_reconnect(item: DownloadItem) -> bool:
        if item.status == "extracting" or item.is_live:
            return False
        if item.engine in ("ytdlp", "webkit", "ftp", "data"):
            return False
        if item.engine == "torrent":
            return True
        return bool(item.supports_range)

    @staticmethod
    def _kill_process_tree(
        proc: subprocess.Popen[bytes],
        *,
        term_timeout: float = 1.0,
        kill_timeout: float = 2.0,
    ) -> None:
        """Terminate a child process tree cleanly on Windows (`taskkill /F /T /PID`) and POSIX (`killpg`)."""
        _fs_kill_process_tree(proc, term_timeout=term_timeout, kill_timeout=kill_timeout)

    def _try_safe_reconnect(
        self,
        *,
        trigger_download_id: str = "",
        host_key: str = "",
        should_stop: Callable[[], bool] | None = None,
        manual_test: bool = False,
        probe_url: str | None = None,
    ) -> dict[str, Any]:
        """Coordinate VPN / router reconnect safely without breaking active transfers.

        Concurrency contract:
        - Workers waiting for the reconnect lock register as `_reconnect_waiters` so the lock holder never waits
          for (or pauses) a sibling that is itself blocked on this lock (classic wait-for-all deadlock).
        - Lock acquisition and the reconnect subprocess are interruptible via pause/cancel/shutdown.
        - A waiter whose sibling already rotated the public IP successfully reuses that result instead of
          running the command again (and instead of being rejected by the 60s minimum interval).
        """
        user_stop = should_stop

        def stop_fn() -> bool:
            if self._stop_manager.is_set():
                return True
            return bool(user_stop()) if user_stop is not None else False

        entry_success_gen = self._reconnect_success_gen
        waiter_id = str(trigger_download_id or "")
        if waiter_id:
            with self._lock:
                self._reconnect_waiters.add(waiter_id)
        try:
            while not self._reconnect_lock.acquire(timeout=0.2):
                if stop_fn():
                    return {
                        "ok": False,
                        "old_ip": "",
                        "new_ip": "",
                        "message": "Reconnect cancelled",
                    }
        finally:
            if waiter_id:
                with self._lock:
                    self._reconnect_waiters.discard(waiter_id)
        try:
            if (
                not manual_test
                and self._reconnect_success_gen != entry_success_gen
                and self._last_reconnect_ok.get("ok")
            ):
                last = dict(self._last_reconnect_ok)
                return {
                    "ok": True,
                    "old_ip": str(last.get("old_ip") or ""),
                    "new_ip": str(last.get("new_ip") or ""),
                    "message": "Public IP was already rotated by a concurrent reconnect",
                }
            return self._try_safe_reconnect_locked(
                trigger_download_id=waiter_id,
                host_key=host_key,
                stop_fn=stop_fn,
                manual_test=manual_test,
                probe_url=probe_url,
            )
        finally:
            self._reconnect_lock.release()

    def _try_safe_reconnect_locked(
        self,
        *,
        trigger_download_id: str,
        host_key: str,
        stop_fn: Callable[[], bool],
        manual_test: bool,
        probe_url: str | None,
    ) -> dict[str, Any]:
        cmd = str(getattr(self.settings, "reconnect_command", "") or "").strip()
        if not cmd:
            return {
                "ok": False,
                "old_ip": "",
                "new_ip": "",
                "message": "No reconnect command configured",
            }
        if not manual_test and (
            not bool(getattr(self.settings, "reconnect_enabled", False))
            or str(getattr(self.settings, "proxy_mode", "off") or "off").strip().lower() == "always_proxy"
        ):
            return {
                "ok": False,
                "old_ip": "",
                "new_ip": "",
                "message": (
                    "Reconnect skipped in Always Proxy mode"
                    if str(getattr(self.settings, "proxy_mode", "off") or "off").strip().lower() == "always_proxy"
                    else "Reconnect fallback is disabled"
                ),
            }

        if manual_test:
            with self._lock:
                busy = any(
                    it.status in ("downloading", "extracting")
                    or (
                        did in self._active_threads
                        and self._active_threads[did].is_alive()
                        and it.status != "seeding"
                    )
                    for did, it in self._items.items()
                )
            if busy:
                return {
                    "ok": False,
                    "old_ip": "",
                    "new_ip": "",
                    "message": "Cannot test reconnect while downloads or extractions are active",
                }

        now_mono = time.monotonic()
        if (
            not manual_test
            and self._last_auto_reconnect_mono > 0.0
            and (now_mono - self._last_auto_reconnect_mono) < RECONNECT_MIN_INTERVAL_SECONDS
        ):
            return {
                "ok": False,
                "old_ip": "",
                "new_ip": "",
                "message": "Reconnect skipped (minimum 60s interval between automatic reconnects)",
            }

        temporarily_paused: list[str] = []
        self._reconnect_pending = True
        try:
            if not manual_test:
                wait_all = bool(getattr(self.settings, "reconnect_wait_for_active", True))
                while not stop_fn():
                    non_resumable_ids: list[str] = []
                    resumable_ids: list[str] = []
                    with self._lock:
                        waiters = set(self._reconnect_waiters)
                        for did, it in self._items.items():
                            # Never wait for (or pause) a sibling worker that is itself blocked on this lock!
                            if did == trigger_download_id or did in waiters:
                                continue
                            is_live_worker = (
                                did in self._active_threads
                                and self._active_threads[did].is_alive()
                                and it.status != "seeding"
                            )
                            if it.status not in ("downloading", "extracting") and not is_live_worker:
                                continue
                            if self._is_item_resumable_across_reconnect(it):
                                resumable_ids.append(did)
                            else:
                                non_resumable_ids.append(did)

                    if wait_all:
                        if not non_resumable_ids and not resumable_ids:
                            break
                        time.sleep(0.1)
                        continue

                    if non_resumable_ids:
                        time.sleep(0.1)
                        continue

                    if resumable_ids:
                        for rid in resumable_ids:
                            if rid not in temporarily_paused:
                                temporarily_paused.append(rid)
                            self.pause(rid)
                        unwind_deadline = time.monotonic() + 3.0
                        while time.monotonic() < unwind_deadline and not stop_fn():
                            with self._lock:
                                still_running = any(
                                    (t := self._active_threads.get(rid)) is not None and t.is_alive()
                                    for rid in resumable_ids
                                )
                            if not still_running:
                                break
                            time.sleep(0.05)
                    break

                if stop_fn():
                    return {
                        "ok": False,
                        "old_ip": "",
                        "new_ip": "",
                        "message": "Reconnect cancelled",
                    }

            old_ip = self._probe_direct_ip(probe_url=probe_url)
            if not manual_test:
                self._last_auto_reconnect_mono = time.monotonic()
            if stop_fn():
                return {
                    "ok": False,
                    "old_ip": old_ip,
                    "new_ip": "",
                    "message": "Reconnect cancelled",
                }

            # On Windows, pass a raw command string so subprocess.list2cmdline does not backslash-escape
            # inner quotes (cmd.exe /d /s /c strips only the outer quote pair and executes cmd verbatim).
            reconnect_argv: str | list[str] = (
                f'cmd.exe /d /s /c "{cmd}"'
                if os.name == "nt"
                else ["/bin/sh", "-c", cmd]
            )
            try:
                proc = subprocess.Popen(
                    reconnect_argv,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    **_popen_session_kwargs(),
                )
            except OSError as exc:
                return {
                    "ok": False,
                    "old_ip": old_ip,
                    "new_ip": "",
                    "message": f"Failed to start reconnect command: {self._redact_err(exc)}",
                }
            self._reconnect_proc = proc
            out_b: bytes = b""
            err_b: bytes = b""
            cancelled = False
            timed_out = False
            cmd_deadline = time.monotonic() + 60.0
            try:
                while True:
                    try:
                        out_b, err_b = proc.communicate(timeout=0.25)
                        break
                    except subprocess.TimeoutExpired:
                        # Pause/cancel/shutdown must interrupt a hung VPN/router script within ~250ms
                        if stop_fn():
                            cancelled = True
                            break
                        if time.monotonic() >= cmd_deadline:
                            timed_out = True
                            break
            finally:
                if cancelled or timed_out or proc.poll() is None:
                    self._kill_process_tree(proc)
                if self._reconnect_proc is proc:
                    self._reconnect_proc = None

            if cancelled:
                return {
                    "ok": False,
                    "old_ip": old_ip,
                    "new_ip": "",
                    "message": "Reconnect cancelled",
                }
            if timed_out:
                return {
                    "ok": False,
                    "old_ip": old_ip,
                    "new_ip": "",
                    "message": "Reconnect command timed out after 60s",
                }

            if proc.returncode != 0:
                raw_tail = (err_b or out_b or b"").decode("utf-8", errors="replace").strip()
                clean_tail = self._redact_err(raw_tail)[:200]
                detail = f": {clean_tail}" if clean_tail else ""
                return {
                    "ok": False,
                    "old_ip": old_ip,
                    "new_ip": "",
                    "message": f"Reconnect command exited with code {proc.returncode}{detail}",
                }

            new_ip = ""
            polls = max(1, int(self._reconnect_poll_attempts))
            for p_idx in range(polls):
                if stop_fn():
                    break
                cand_ip = self._probe_direct_ip(probe_url=probe_url)
                if cand_ip:
                    new_ip = cand_ip
                    if new_ip != old_ip:
                        break
                if p_idx + 1 < polls:
                    self._sleep_interruptible(float(self._reconnect_poll_interval), stop_fn)

            if new_ip and new_ip != old_ip:
                # Clear 'direct' and dual-stack direct ('direct_ipv4'/'direct_ipv6') cooldowns on IP-scoped hosts,
                # invalidate cached local IP families, and wake any quota-paused sibling transfers.
                direct_routes = ("direct", *DUAL_STACK_DIRECT_IDS)
                cleared_hosts: set[str] = set()
                for rc in self.db.get_all_host_route_cooldowns():
                    if rc["route_id"] in direct_routes and is_ip_scoped_quota_host(str(rc["host_key"])):
                        cleared_hosts.add(str(rc["host_key"]))
                if host_key and is_ip_scoped_quota_host(host_key):
                    cleared_hosts.add(host_key)
                for ch_hk in cleared_hosts:
                    for dr_id in direct_routes:
                        self.quotas.clear_cooldown(ch_hk, route_id=dr_id)
                inv_fn = getattr(getattr(self, "proxies", None), "invalidate_local_ip_cache", None)
                if callable(inv_fn):
                    try:
                        inv_fn()
                    except Exception:
                        pass
                try:
                    clear_network_caches()
                except Exception:
                    pass

                woken: list[DownloadItem] = []
                with self._lock:
                    for did, it in self._items.items():
                        if (
                            did != trigger_download_id
                            and it.status == "paused"
                            and it.quota_reset_at > 0.0
                            and it.host_key in cleared_hosts
                        ):
                            it.status = "queued"
                            it.quota_reset_at = 0.0
                            it.error = ""
                            woken.append(it)
                    if woken:
                        self.db.upsert_downloads_batch(woken)
                        self._scheduler_wake.set()

                msg = f"Reconnected successfully ({old_ip or 'offline'} -> {new_ip})"
                result_ok = {
                    "ok": True,
                    "old_ip": old_ip,
                    "new_ip": new_ip,
                    "message": msg,
                }
                if not manual_test:
                    self._last_reconnect_ok = dict(result_ok)
                    self._reconnect_success_gen += 1
                if self._on_toast:
                    try:
                        self._on_toast("IP Reconnected", msg, "success")
                    except Exception:
                        pass
                return result_ok

            fail_msg = (
                f"Public IP did not change after reconnect ({new_ip})"
                if new_ip
                else "Could not verify new public IP after reconnect"
            )
            return {
                "ok": False,
                "old_ip": old_ip,
                "new_ip": new_ip,
                "message": fail_msg,
            }
        finally:
            self._reconnect_pending = False
            # During app shutdown, temporarily paused items must stay "paused" in SQLite (never auto-start next launch)
            if temporarily_paused and not self._stop_manager.is_set():
                resumed_items: list[DownloadItem] = []
                with self._lock:
                    for pid in temporarily_paused:
                        it_p = self._items.get(pid)
                        if it_p is not None and it_p.status == "paused":
                            it_p.status = "queued"
                            resumed_items.append(it_p)
                    if resumed_items:
                        self.db.upsert_downloads_batch(resumed_items)
                        self._scheduler_wake.set()
            self._scheduler_wake.set()
            self._emit_update(force=True)

    def test_reconnect(self, *, probe_url: str | None = None) -> dict[str, Any]:
        """Run a safe interactive test of the configured reconnect command when idle."""
        return self._try_safe_reconnect(manual_test=True, probe_url=probe_url)
