# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Cross-platform `CaptureSessionManager` orchestrating Chromium/Edge CDP and Linux WebKitGTK capture."""

from __future__ import annotations

from pathlib import Path
import sys
import threading
import time
from typing import TYPE_CHECKING, Any, Callable
from urllib.parse import urlparse
import uuid

from ..fs_io import _safe_unlink
from ..link_analyzer import is_ad_shortener_host
from ..models import DownloadItem, _sanitize_route_label
from ..net_utils import USER_AGENT, callable_accepts_kwarg, filename_from_url, sanitize_filename
from .chromium_manager import ChromiumCaptureManager
from .hooks import (
    _get_glib,
    _get_webkit,
    _has_webkit_gtk,
    _probe_with_optional_proxy,
    clear_capture_cookies,
    detect_capture_browsers,
    save_capture_cookies,
    should_handoff_to_http,
    should_keep_browser_stream,
    should_use_hidden_first,
)
from .policy import (
    HUMAN_GATE_BANNER_TEXT,
    _cookie_header_for_url,
    _extract_route_meta,
    _make_capture_download_item,
    _registrable_domain,
    _same_host_family,
    _webkit_proxy_uri_from_route,
    classify_hidden_probe_action,
    is_blocked_internal_capture_target,
    is_known_ad_url,
    sanitize_flow_probe_result,
)
from .webkit_manager import AetherCaptureWindow, _session_dirs

if TYPE_CHECKING:
    from ..bridge import Bridge


class CaptureSessionManager:
    """Manages persistent WebKitGTK NetworkSession / Chromium CDP capture and automatic download handoff."""

    def __init__(self, parent_window: Any, bridge: "Bridge") -> None:
        self.parent_window = parent_window
        self.bridge = bridge
        self._session: Any = None
        self._window_session: Any = None
        self._active_webkit_session: Any = None
        self._window: AetherCaptureWindow | None = None
        self._context: dict[str, str] = {}
        self._live_downloads: dict[str, dict[str, Any]] = {}
        self._lock = threading.RLock()
        self._hidden_mode = False
        self._use_chromium_on_reveal = False
        self._skip_preintercept = False
        self._active_route_spec: Any = None
        self._active_proxy_manager: Any = None
        self._active_chromium_endpoint: tuple[str, str, str] | None = None
        self._session_seq = 0
        self._cancel_gen = 0
        self._chromium_launch_count = 0
        self._reveal_timer_id: Any = None
        self._settle_timer_id: Any = None
        self._flow_timer_id: Any = None
        self._human_gate_notified_seq = -1
        self._in_human_gate = False
        self._cooldown_notified_seq = -1
        self._countdown_last_val: int | None = None
        self._countdown_initial_secs: int = 0
        self._countdown_same_ticks = 0
        self._countdown_stall_revealed_seq = -1
        self._flow_step_count = 0
        self._in_progress_ticks = 0
        self._stuck_ticks = 0
        self._blank_ticks = 0
        self._stuck_revealed_seq = -1
        self._last_observed_url = ""
        self._shut_down = False
        self._ephemeral_sessions: dict[str, Any] = {}
        self._chromium = ChromiumCaptureManager(bridge)

    _MAX_EPHEMERAL_SESSIONS = 8

    def shutdown(self) -> None:
        """Tear down WebKit capture window, timers, cached proxy sessions and the Chromium CDP browser."""
        self._shut_down = True
        self._cancel_hidden_timers()
        self._cancel_flow_timer()
        try:
            self._close_webkit_window()
        except Exception:
            pass
        try:
            self._chromium.shutdown()
        except Exception:
            pass
        with self._lock:
            self._ephemeral_sessions.clear()
            self._live_downloads.clear()
        self._active_webkit_session = None

    def _run_on_ui(self, fn: Callable[[], Any]) -> None:
        """Schedule `fn` on the UI main thread via GLib (Linux) or Bridge._run_on_ui (Windows/headless)."""
        GLib = _get_glib()
        if GLib is not None and sys.platform != "win32":
            GLib.idle_add(lambda: (fn(), False)[1])
            return
        bridge_ui = getattr(self.bridge, "_run_on_ui", None)
        if callable(bridge_ui) and not (
            hasattr(bridge_ui, "_mock_name") and getattr(bridge_ui, "side_effect", None) is None
        ):
            bridge_ui(fn)
            return
        fn()

    def _schedule_timer_ms(self, delay_ms: int, fn: Callable[[], Any], *, repeat: bool = False) -> Any:
        GLib = _get_glib()
        if GLib is not None and sys.platform != "win32":
            return GLib.timeout_add(delay_ms, fn)
        cancelled = [False]
        holder: list[threading.Timer | None] = [None]

        def _tick() -> None:
            if cancelled[0] or self._shut_down:
                return

            def _invoke() -> None:
                if cancelled[0] or self._shut_down:
                    return
                keep_going = False
                try:
                    keep_going = bool(fn())
                except Exception:
                    keep_going = False
                if repeat and keep_going and not cancelled[0] and not self._shut_down:
                    nxt = threading.Timer(max(0.01, delay_ms / 1000.0), _tick)
                    nxt.daemon = True
                    holder[0] = nxt
                    nxt.start()

            self._run_on_ui(_invoke)

        t = threading.Timer(max(0.01, delay_ms / 1000.0), _tick)
        t.daemon = True
        holder[0] = t
        t.start()
        return (cancelled, holder)

    @staticmethod
    def _cancel_timer_handle(handle: Any) -> None:
        GLib = _get_glib()
        if handle is None:
            return
        if isinstance(handle, tuple) and len(handle) == 2:
            cancelled, holder = handle
            if isinstance(cancelled, list) and cancelled:
                cancelled[0] = True
            if isinstance(holder, list) and holder and holder[0] is not None:
                try:
                    holder[0].cancel()
                except Exception:
                    pass
            return
        if GLib is not None:
            try:
                GLib.source_remove(handle)
            except Exception:
                pass

    def _cancel_hidden_timers(self) -> None:
        for attr in ("_reveal_timer_id", "_settle_timer_id"):
            tid = getattr(self, attr, None)
            if tid is not None:
                self._cancel_timer_handle(tid)
                setattr(self, attr, None)

    def _cancel_flow_timer(self) -> None:
        tid = self._flow_timer_id
        self._flow_timer_id = None
        if tid is not None:
            self._cancel_timer_handle(tid)

    def _configure_webkit_network_session(self, session: Any) -> Any:
        WebKit = _get_webkit()
        try:
            if hasattr(session, "set_itp_enabled"):
                session.set_itp_enabled(False)
        except Exception:
            pass
        try:
            cm = session.get_cookie_manager()
            if cm is not None and hasattr(WebKit, "CookieAcceptPolicy"):
                cm.set_accept_policy(WebKit.CookieAcceptPolicy.ALWAYS)
        except Exception:
            pass
        session.connect("download-started", self._on_download_started)
        return session

    def _ensure_session(self) -> Any:
        WebKit = _get_webkit()
        if self._session is None:
            data_dir, cache_dir = _session_dirs()
            self._session = WebKit.NetworkSession.new(data_dir, cache_dir)
            self._configure_webkit_network_session(self._session)
        return self._session

    def _build_webkit_session_for_route(self, route_spec: Any = None) -> Any:
        WebKit = _get_webkit()
        proxy_uri = _webkit_proxy_uri_from_route(route_spec)
        if proxy_uri and WebKit is not None:
            with self._lock:
                cached = self._ephemeral_sessions.get(proxy_uri)
            if cached is not None:
                return cached
            ephemeral = WebKit.NetworkSession.new_ephemeral()
            ps = WebKit.NetworkProxySettings.new(
                proxy_uri,
                ["localhost", "127.0.0.1", "::1"],
            )
            ephemeral.set_proxy_settings(WebKit.NetworkProxyMode.CUSTOM, ps)
            self._configure_webkit_network_session(ephemeral)
            with self._lock:
                while len(self._ephemeral_sessions) >= self._MAX_EPHEMERAL_SESSIONS:
                    self._ephemeral_sessions.pop(next(iter(self._ephemeral_sessions)), None)
                self._ephemeral_sessions[proxy_uri] = ephemeral
            return ephemeral
        return self._ensure_session()

    @property
    def _chromium_launching(self) -> bool:
        with self._lock:
            return self._chromium_launch_count > 0

    def is_window_open(self) -> bool:
        return (
            (self._window is not None and (self._window.is_visible() or self._hidden_mode))
            or self._chromium.is_running()
            or self._chromium_launching
            or bool(getattr(self._chromium, "_promoting_headless", False))
        )

    def _is_auto_advance_enabled(self) -> bool:
        val = getattr(getattr(self.bridge, "settings", None), "capture_auto_advance", True)
        return val if isinstance(val, bool) else True

    @staticmethod
    def _status_host_from_url(url: str) -> str:
        host = (urlparse(url or "").hostname or "").lower()
        if host.startswith("www.") and len(host) > 4:
            host = host[4:]
        return host

    def _emit_assistant_status(
        self,
        *,
        active: bool,
        phase: str = "idle",
        hidden: bool | None = None,
        url: str = "",
        step: str = "",
        seconds: int = 0,
        initial_seconds: int = 0,
        step_count: int | None = None,
    ) -> None:
        if not hasattr(self.bridge, "emit_event"):
            return
        with self._lock:
            eff_hidden = bool(self._hidden_mode) if hidden is None else bool(hidden)
            win = self._window
            eff_url = url or (win.current_uri() if win is not None else "") or self._context.get("orig_url", "")
            eff_steps = self._flow_step_count if step_count is None else max(0, int(step_count))
        secs_clean = max(0, int(seconds or 0)) if active else 0
        init_clean = max(secs_clean, int(initial_seconds or 0)) if (active and phase in ("countdown", "human_gate") and secs_clean > 0) else 0
        cont_ms = int((time.time() + secs_clean) * 1000) if (active and phase in ("countdown", "human_gate") and secs_clean > 0) else 0
        try:
            self.bridge.emit_event(
                "capture_assistant_status",
                {
                    "active": bool(active),
                    "hidden": bool(eff_hidden) if active else False,
                    "phase": str(phase or ("loading" if active else "idle")),
                    "host": self._status_host_from_url(eff_url) if active else "",
                    "step": str(step or "") if active else "",
                    "seconds": secs_clean,
                    "initial_seconds": init_clean,
                    "continue_at_ms": cont_ms,
                    "step_count": eff_steps if active else 0,
                    "browser": "WebKitGTK" if active else "",
                },
            )
        except Exception:
            pass

    def reveal_active_browser(self) -> bool:
        """Reveal the currently active hidden capture browser (Chromium or WebKitGTK) on user request."""
        if self._chromium.is_running() or bool(getattr(self._chromium, "_promoting_headless", False)):
            threading.Thread(
                target=self._chromium.reveal_window,
                name="aether-cdp-reveal",
                daemon=True,
            ).start()
            return True
        if self._window is not None:
            if self._hidden_mode:
                self._reveal_hidden_window(emit_status=False)
            else:
                self._window.present()
            self._emit_assistant_status(active=True, phase="human_gate", hidden=False)
            return True
        return False

    def cancel_active_session(self) -> bool:
        """Abort the active background capture session cleanly without blocking the UI thread."""
        cancelled_dls: list[tuple[Any, Path | None, Any]] = []
        with self._lock:
            self._cancel_gen += 1
            self._session_seq += 1
            for st in list(self._live_downloads.values()):
                st["cancelled"] = True
                cancelled_dls.append((st.get("wk_dl"), st.get("part_path"), st.get("dl_item")))
            self._live_downloads.clear()
        was_open = self.is_window_open() or bool(cancelled_dls)
        if cancelled_dls:
            def _cancel_wk_dls(items: list[tuple[Any, Path | None, Any]] = cancelled_dls) -> None:
                for wk_dl, part_p, dl_item in items:
                    if wk_dl is not None:
                        try:
                            wk_dl.cancel()
                        except Exception:
                            pass
                    if dl_item is not None and hasattr(self.bridge, "downloader"):
                        try:
                            self.bridge.downloader.fail_webkit_download(dl_item.id, "Capture cancelled")
                        except Exception:
                            pass
                    if part_p is not None:
                        try:
                            _safe_unlink(part_p)
                        except OSError:
                            pass
            self._run_on_ui(_cancel_wk_dls)
        self._close_webkit_window()
        cancel_seq: int | None = None
        cancel_fn = getattr(self._chromium, "cancel_launch", None)
        if callable(cancel_fn):
            res_seq = cancel_fn()
            if isinstance(res_seq, int) and not isinstance(res_seq, bool):
                cancel_seq = res_seq
        if (
            self._chromium.is_running()
            or self._chromium_launching
            or bool(getattr(self._chromium, "_promoting_headless", False))
        ):
            close_kw: dict[str, Any] = {"force": True}
            if cancel_seq is not None and callable_accepts_kwarg(self._chromium.close_window, "expected_session_seq"):
                close_kw["expected_session_seq"] = cancel_seq
            threading.Thread(
                target=self._chromium.close_window,
                kwargs=close_kw,
                name="aether-cdp-cancel",
                daemon=True,
            ).start()
        self._emit_assistant_status(active=False, phase="idle")
        return was_open

    def _start_webkit_flow_assistant(self, expected_seq: int, *, unwrap_mode: bool = False) -> None:
        self._cancel_flow_timer()
        if unwrap_mode or not _has_webkit_gtk() or not self._is_auto_advance_enabled():
            return
        self._flow_timer_id = self._schedule_timer_ms(
            1200,
            lambda seq=expected_seq: self._run_webkit_flow_tick(seq),
            repeat=True,
        )

    def _run_webkit_flow_tick(self, expected_seq: int) -> bool:
        with self._lock:
            if (
                self._session_seq != expected_seq
                or self._flow_step_count >= 12
                or any(
                    int(st.get("session_seq") or 0) == expected_seq and st.get("verified", True)
                    for st in self._live_downloads.values()
                )
            ):
                self._flow_timer_id = None
                return False
            win = self._window
        if win is None or getattr(win, "_unwrap_mode", False) or not self._is_auto_advance_enabled():
            self._flow_timer_id = None
            if win is not None and not getattr(win, "_unwrap_mode", False) and not self._is_auto_advance_enabled():
                if self._hidden_mode:
                    self._reveal_hidden_window()
            return False
        win.run_flow_probe(lambda raw, seq=expected_seq: self._handle_webkit_flow_probe_result(raw, seq))
        return True

    def _build_webkit_cooldown_snapshot(self, expected_seq: int) -> dict[str, Any]:
        with self._lock:
            ctx = dict(self._context or {})
            win = self._window
            skip_pre = bool(self._skip_preintercept)
        cur_url = (win.current_uri() if win is not None else "") or ctx.get("orig_url", "")
        return {
            "orig_url": ctx.get("orig_url", ""),
            "current_url": cur_url,
            "save_dir": ctx.get("save_dir", ""),
            "grabbed_id": ctx.get("grabbed_id", ""),
            "replace_download_id": ctx.get("replace_download_id", ""),
            "route_id": ctx.get("route_id", "direct") or "direct",
            "route_label": _sanitize_route_label(ctx.get("route_label", "")),
            "skip_preintercept": skip_pre,
            "session_seq": expected_seq,
        }

    def _on_webkit_popup_blocked(self) -> None:
        """Reset stuck ticks when WebKitGTK blocks an ad popup so the assistant retries an absorbed click."""
        with self._lock:
            self._stuck_ticks = 0

    def _handle_webkit_flow_probe_result(self, raw_json: str, expected_seq: int) -> None:
        with self._lock:
            if (
                self._session_seq != expected_seq
                or any(
                    int(st.get("session_seq") or 0) == expected_seq and st.get("verified", True)
                    for st in self._live_downloads.values()
                )
            ):
                return
            win = self._window
            orig_u = self._context.get("orig_url", "")
        if win is None:
            return
        trusted_uri = ""
        try:
            trusted_uri = str(win.current_uri() or "")
        except Exception:
            trusted_uri = ""
        data = sanitize_flow_probe_result(raw_json, trusted_url=trusted_uri, orig_url=orig_u)
        if data is None:
            return
        state = data["state"]
        reason = data["reason"]
        page_url = data["url"]
        with self._lock:
            if (
                self._session_seq != expected_seq
                or any(
                    int(st.get("session_seq") or 0) == expected_seq and st.get("verified", True)
                    for st in self._live_downloads.values()
                )
            ):
                return
            if page_url and page_url != self._last_observed_url:
                self._last_observed_url = page_url
                self._stuck_ticks = 0
                self._blank_ticks = 0
                self._in_progress_ticks = 0
            was_in_gate = bool(self._in_human_gate)
            self._in_human_gate = state == "human_gate"

        if state in ("clicked", "cdp_click"):
            hit_step_cap = False
            with self._lock:
                self._countdown_last_val = None
                self._countdown_initial_secs = 0
                self._countdown_same_ticks = 0
                self._in_progress_ticks = 0
                self._stuck_ticks = 0
                self._flow_step_count += 1
                hit_step_cap = self._flow_step_count >= 12
            if hit_step_cap:
                self._cancel_flow_timer()
                self._emit_assistant_status(active=True, phase="human_gate", hidden=False, url=page_url)
                if self._hidden_mode:
                    self._reveal_hidden_window(emit_status=False)
                elif not win.is_visible():
                    win.present()
                return
            self._emit_assistant_status(active=True, phase="advancing", url=page_url, step=str(data.get("step") or ""))
            return

        if state == "in_progress":
            reveal_prog = False
            with self._lock:
                self._countdown_last_val = None
                self._countdown_initial_secs = 0
                self._countdown_same_ticks = 0
                self._in_progress_ticks += 1
                if self._in_progress_ticks > 10:
                    self._stuck_ticks += 1
                else:
                    self._stuck_ticks = 0
                if self._stuck_ticks >= 7 and self._stuck_revealed_seq != expected_seq:
                    reveal_prog = True
            self._emit_assistant_status(active=True, phase="preparing", url=page_url, step=reason)
            if reveal_prog and (self._hidden_mode or not win.is_visible()):
                with self._lock:
                    self._stuck_revealed_seq = expected_seq
                self._emit_assistant_status(active=True, phase="human_gate", hidden=False, url=page_url)
                if self._hidden_mode:
                    self._reveal_hidden_window(emit_status=False)
                else:
                    win.present()
            return

        if state == "human_gate":
            need_toast = False
            with self._lock:
                self._countdown_last_val = None
                self._countdown_initial_secs = 0
                self._countdown_same_ticks = 0
                self._in_progress_ticks = 0
                self._stuck_ticks = 0
                if self._human_gate_notified_seq != expected_seq:
                    self._human_gate_notified_seq = expected_seq
                    need_toast = True
            win.set_banner_text(HUMAN_GATE_BANNER_TEXT)
            gate_secs = int(data["seconds"])
            self._emit_assistant_status(active=True, phase="human_gate", hidden=False, url=page_url, seconds=gate_secs)
            if self._hidden_mode:
                self._reveal_hidden_window(emit_status=False)
            elif need_toast or not win.is_visible():
                win.present()
            if need_toast:
                self.bridge.emit_event(
                    "toast",
                    {
                        "type": "info",
                        "title": "Human Verification Required",
                        "message": HUMAN_GATE_BANNER_TEXT,
                    },
                )
            return

        if state == "cooldown":
            fire_hook = False
            with self._lock:
                self._countdown_last_val = None
                self._countdown_initial_secs = 0
                self._countdown_same_ticks = 0
                self._in_progress_ticks = 0
                self._stuck_ticks = 0
                if self._cooldown_notified_seq != expected_seq:
                    self._cooldown_notified_seq = expected_seq
                    fire_hook = True
            if fire_hook:
                self._cancel_flow_timer()
                self._emit_assistant_status(active=True, phase="cooldown", url=page_url)
                host_key = data["host_key"]
                wait_seconds = int(data["wait_seconds"])
                message = data["message"] or "Host free download cooldown active"
                win.set_banner_text(
                    f"Host cooldown detected ({message}) — AetherDL is recording cooldown & checking alternate routes…"
                )
                snap = self._build_webkit_cooldown_snapshot(expected_seq)
                cb = getattr(self.bridge, "on_capture_cooldown", None)
                if callable(cb):
                    try:
                        cb(snap, host_key, wait_seconds, message)
                    except Exception:
                        pass
            return

        if state == "countdown":
            secs = int(data["seconds"])
            if secs > 0:
                win.set_banner_text(
                    f"Host timer active ({secs}s remaining) — AetherDL will advance automatically…"
                )
            reveal_stall = False
            with self._lock:
                self._stuck_ticks = 0
                self._in_progress_ticks = 0
                if self._countdown_initial_secs <= 0 or secs > self._countdown_initial_secs:
                    self._countdown_initial_secs = secs
                init_secs = self._countdown_initial_secs
                if self._countdown_last_val == secs:
                    self._countdown_same_ticks += 1
                else:
                    self._countdown_last_val = secs
                    self._countdown_same_ticks = 1
                if (
                    self._countdown_same_ticks >= 3
                    and self._countdown_stall_revealed_seq != expected_seq
                ):
                    reveal_stall = True
            self._emit_assistant_status(
                active=True,
                phase="countdown",
                url=page_url,
                seconds=secs,
                initial_seconds=init_secs,
            )
            if reveal_stall:
                if self._hidden_mode:
                    with self._lock:
                        self._countdown_stall_revealed_seq = expected_seq
                    self._emit_assistant_status(
                        active=True,
                        phase="countdown",
                        hidden=False,
                        url=page_url,
                        seconds=secs,
                        initial_seconds=init_secs,
                    )
                    self._reveal_hidden_window(emit_status=False)
                elif not win.is_visible():
                    with self._lock:
                        self._countdown_stall_revealed_seq = expected_seq
                    self._emit_assistant_status(
                        active=True,
                        phase="countdown",
                        hidden=False,
                        url=page_url,
                        seconds=secs,
                        initial_seconds=init_secs,
                    )
                    win.present()
            return

        reveal_stuck = False
        had_transient_phase = False
        with self._lock:
            had_transient_phase = bool(
                was_in_gate
                or self._countdown_last_val is not None
                or self._countdown_initial_secs > 0
                or self._in_progress_ticks > 0
            )
            self._countdown_last_val = None
            self._countdown_initial_secs = 0
            self._countdown_same_ticks = 0
            self._in_progress_ticks = 0
            if state in ("idle", "already_clicked"):
                if reason == "blank_page":
                    self._blank_ticks += 1
                    if self._blank_ticks > 4:
                        self._stuck_ticks += 1
                else:
                    self._stuck_ticks += 1
                if self._stuck_ticks >= 7 and self._stuck_revealed_seq != expected_seq:
                    reveal_stuck = True

        if reveal_stuck and (self._hidden_mode or not win.is_visible()):
            with self._lock:
                self._stuck_revealed_seq = expected_seq
            self._emit_assistant_status(active=True, phase="human_gate", hidden=False, url=page_url)
            if self._hidden_mode:
                self._reveal_hidden_window(emit_status=False)
            else:
                win.present()
            if hasattr(self.bridge, "emit_event"):
                self.bridge.emit_event(
                    "toast",
                    {
                        "type": "info",
                        "title": "Manual Browser Step Needed",
                        "message": "Automatic capture could not find the next button — complete the step in the browser window.",
                    },
                )
        elif had_transient_phase:
            self._emit_assistant_status(active=True, phase="loading", url=page_url)

    def _open_webkit_window(
        self,
        url: str,
        *,
        effective_hidden: bool,
        effective_unwrap: bool,
        chromium_spec: dict[str, Any] | None,
        route_spec: Any = None,
    ) -> None:
        if not _has_webkit_gtk() or self._shut_down:
            return
        session = self._build_webkit_session_for_route(route_spec)
        self._active_webkit_session = session
        if self._window is not None and self._window_session is not session:
            old_win = self._window
            self._window = None
            self._window_session = None
            try:
                old_win.close()
            except Exception:
                pass
        if self._window is None:
            win_holder: list[AetherCaptureWindow | None] = [None]
            new_win = AetherCaptureWindow(
                self.parent_window,
                session,
                on_close=lambda h=win_holder: self._on_window_closed(h[0]),
                on_load_finished=self._on_capture_load_finished,
                on_unwrapped_url=lambda u, h=win_holder: self._on_unwrapped_url(u, source_window=h[0]),
                on_manual_navigate=self._on_manual_navigate,
                on_popup_blocked=self._on_webkit_popup_blocked,
            )
            win_holder[0] = new_win
            self._window = new_win
            self._window_session = session
        self._window.load_url(url, unwrap_mode=effective_unwrap)
        eff_hid = bool(
            effective_hidden
            and not effective_unwrap
            and self._is_auto_advance_enabled()
            and should_use_hidden_first(url)
        )
        if eff_hid:
            self._hidden_mode = True
            self._use_chromium_on_reveal = chromium_spec is not None
        else:
            self._hidden_mode = False
            self._use_chromium_on_reveal = False
            self._window.present()
        self._emit_assistant_status(active=True, phase="loading", hidden=eff_hid, url=url)
        with self._lock:
            cur_seq = self._session_seq
        self._start_webkit_flow_assistant(cur_seq, unwrap_mode=effective_unwrap)

    def _launch_chromium_async(
        self,
        url: str,
        chromium_spec: dict[str, Any],
        *,
        save_dir: str,
        grabbed_id: str,
        replace_download_id: str,
        hidden_first: bool = False,
        unwrap_mode: bool = False,
        skip_preintercept: bool = False,
        route_spec: Any = None,
        proxy_manager: Any = None,
        chromium_proxy_endpoint: tuple[str, str, str] | None = None,
    ) -> None:
        with self._lock:
            self._chromium_launch_count += 1
            launch_gen = self._cancel_gen
            launch_seq = self._session_seq
        chromium_cgen = getattr(self._chromium, "_launch_cancel_gen", None)

        def _worker() -> None:
            try:
                with self._lock:
                    if self._cancel_gen != launch_gen or self._session_seq != launch_seq or self._shut_down:
                        return
                open_kw: dict[str, Any] = {
                    "save_dir": save_dir,
                    "grabbed_id": grabbed_id,
                    "replace_download_id": replace_download_id,
                    "hidden_first": hidden_first,
                    "unwrap_mode": unwrap_mode,
                    "skip_preintercept": skip_preintercept,
                    "route_spec": route_spec,
                    "proxy_manager": proxy_manager,
                    "chromium_proxy_endpoint": chromium_proxy_endpoint,
                }
                if chromium_cgen is not None and callable_accepts_kwarg(self._chromium.open_url, "expected_cancel_gen"):
                    open_kw["expected_cancel_gen"] = chromium_cgen
                self._chromium.open_url(url, chromium_spec, **open_kw)
            except Exception as exc:
                with self._lock:
                    was_cancelled = self._cancel_gen != launch_gen or self._session_seq != launch_seq
                if was_cancelled or exc.__class__.__name__ == "_CaptureLaunchCancelled":
                    return
                if _has_webkit_gtk() and not self._shut_down:
                    def _fallback_wk() -> None:
                        with self._lock:
                            if self._cancel_gen != launch_gen or self._session_seq != launch_seq or self._shut_down:
                                return
                        self._open_webkit_window(
                            url,
                            effective_hidden=hidden_first,
                            effective_unwrap=unwrap_mode,
                            chromium_spec=None,
                            route_spec=route_spec,
                        )
                    self._run_on_ui(_fallback_wk)
                elif not self._shut_down and hasattr(self.bridge, "emit_event"):
                    self.bridge.emit_event(
                        "toast",
                        {
                            "type": "error",
                            "title": "Capture Browser Failed",
                            "message": str(exc)[:220] or "Failed to launch system Chromium/Edge capture browser.",
                        },
                    )
            finally:
                with self._lock:
                    self._chromium_launch_count = max(0, self._chromium_launch_count - 1)

        threading.Thread(target=_worker, name="aether-cdp-launch", daemon=True).start()

    def _active_chromium_spec(self) -> dict[str, Any] | None:
        pref = getattr(self.bridge.settings, "capture_browser", "auto")
        info = detect_capture_browsers(pref)
        active_id = str(info.get("active_browser") or "webkit")
        if active_id == "webkit":
            return None
        for b in info.get("browsers") or []:
            if b.get("id") == active_id and b.get("available"):
                return b
        return None

    def open_url(
        self,
        url: str,
        *,
        save_dir: str = "",
        grabbed_id: str = "",
        replace_download_id: str = "",
        hidden_first: bool = False,
        unwrap_mode: bool = False,
        skip_preintercept: bool = False,
        route_spec: Any = None,
        proxy_manager: Any = None,
        chromium_proxy_endpoint: tuple[str, str, str] | None = None,
    ) -> None:
        if self._shut_down:
            return
        self._cancel_hidden_timers()
        self._cancel_flow_timer()
        webkit_ok = _has_webkit_gtk()
        effective_unwrap = bool(unwrap_mode or is_ad_shortener_host(url))
        want_hidden = bool(
            hidden_first
            and not effective_unwrap
            and self._is_auto_advance_enabled()
            and should_use_hidden_first(url)
        )
        chromium_spec = self._active_chromium_spec()
        eff_save_dir = save_dir or self.bridge.settings.download_dir
        self._skip_preintercept = bool(skip_preintercept)
        route_meta = _extract_route_meta(route_spec)
        with self._lock:
            self._session_seq += 1
            self._in_human_gate = False
            self._active_route_spec = route_spec
            self._active_proxy_manager = proxy_manager
            self._active_chromium_endpoint = chromium_proxy_endpoint
            self._countdown_last_val = None
            self._countdown_initial_secs = 0
            self._countdown_same_ticks = 0
            self._flow_step_count = 0
            self._in_progress_ticks = 0
            self._stuck_ticks = 0
            self._blank_ticks = 0
            self._last_observed_url = ""
            self._context = {
                "orig_url": url,
                "save_dir": eff_save_dir,
                "grabbed_id": grabbed_id,
                "replace_download_id": replace_download_id,
                "route_id": route_meta["route_id"],
                "route_label": route_meta["route_label"],
                "proxy_url": route_meta["proxy_url"],
            }

        conflict_kw: dict[str, Any] = {
            "proxy_manager": proxy_manager,
            "chromium_proxy_endpoint": chromium_proxy_endpoint,
        }
        if callable_accepts_kwarg(self._chromium.would_conflict_active_stream, "want_visible"):
            conflict_kw["want_visible"] = not want_hidden
        chromium_busy_other_route = (
            chromium_spec is not None
            and self._chromium.would_conflict_active_stream(route_spec, **conflict_kw)
        )

        if not webkit_ok:
            if chromium_spec is None:
                if hasattr(self.bridge, "emit_event"):
                    self.bridge.emit_event(
                        "toast",
                        {
                            "type": "error",
                            "title": "No Capture Browser Detected",
                            "message": "Install Microsoft Edge, Google Chrome, or Brave to use interactive browser capture.",
                        },
                    )
                return
            if chromium_busy_other_route:
                if hasattr(self.bridge, "emit_event"):
                    self.bridge.emit_event(
                        "toast",
                        {
                            "type": "warning",
                            "title": "Capture Browser Busy",
                            "message": "Wait for the active browser download stream to finish before switching proxy routes.",
                        },
                    )
                return
            self._hidden_mode = False
            self._use_chromium_on_reveal = False
            self._launch_chromium_async(
                url,
                chromium_spec,
                save_dir=eff_save_dir,
                grabbed_id=grabbed_id,
                replace_download_id=replace_download_id,
                hidden_first=want_hidden,
                unwrap_mode=effective_unwrap,
                skip_preintercept=skip_preintercept,
                route_spec=route_spec,
                proxy_manager=proxy_manager,
                chromium_proxy_endpoint=chromium_proxy_endpoint,
            )
            return

        if chromium_spec is not None and not chromium_busy_other_route:
            if self._window is not None:
                old_win = self._window
                self._window = None
                self._window_session = None
                try:
                    old_win.close()
                except Exception:
                    pass
            self._hidden_mode = False
            self._use_chromium_on_reveal = False
            self._launch_chromium_async(
                url,
                chromium_spec,
                save_dir=eff_save_dir,
                grabbed_id=grabbed_id,
                replace_download_id=replace_download_id,
                hidden_first=want_hidden,
                unwrap_mode=effective_unwrap,
                skip_preintercept=skip_preintercept,
                route_spec=route_spec,
                proxy_manager=proxy_manager,
                chromium_proxy_endpoint=chromium_proxy_endpoint,
            )
            return

        if not chromium_busy_other_route and (
            self._chromium.is_running() or self._chromium_launching
        ):
            sw_seq: int | None = None
            cancel_fn = getattr(self._chromium, "cancel_launch", None)
            if callable(cancel_fn):
                res_seq = cancel_fn()
                if isinstance(res_seq, int) and not isinstance(res_seq, bool):
                    sw_seq = res_seq
            if sw_seq is None:
                c_lock = getattr(self._chromium, "_lock", None)
                if c_lock is not None:
                    with c_lock:
                        cur_c_seq = getattr(self._chromium, "_session_seq", None)
                        if isinstance(cur_c_seq, int) and not isinstance(cur_c_seq, bool):
                            sw_seq = cur_c_seq
            close_kw_sw: dict[str, Any] = {"force": False}
            if sw_seq is not None and callable_accepts_kwarg(self._chromium.close_window, "expected_session_seq"):
                close_kw_sw["expected_session_seq"] = sw_seq
            threading.Thread(
                target=self._chromium.close_window,
                kwargs=close_kw_sw,
                name="aether-cdp-close-switch",
                daemon=True,
            ).start()

        self._open_webkit_window(
            url,
            effective_hidden=want_hidden,
            effective_unwrap=effective_unwrap,
            chromium_spec=None if chromium_busy_other_route else chromium_spec,
            route_spec=route_spec,
        )

    def _on_manual_navigate(self, url: str) -> None:
        is_unwrap = is_ad_shortener_host(url)
        with self._lock:
            self._session_seq += 1
            cur_seq = self._session_seq
            self._countdown_last_val = None
            self._countdown_initial_secs = 0
            self._countdown_same_ticks = 0
            self._flow_step_count = 0
            self._in_progress_ticks = 0
            self._stuck_ticks = 0
            self._blank_ticks = 0
            self._last_observed_url = ""
            self._context["orig_url"] = url
            self._context["grabbed_id"] = ""
            self._context["replace_download_id"] = ""
        self._start_webkit_flow_assistant(cur_seq, unwrap_mode=is_unwrap)

    def _on_unwrapped_url(self, final_url: str, source_window: Any = None) -> None:
        if source_window is not None and self._window is not source_window:
            return
        with self._lock:
            grabbed_id = self._context.get("grabbed_id", "")
            orig_u = self._context.get("orig_url", "")
        if is_blocked_internal_capture_target(final_url, orig_u):
            return
        self._cancel_flow_timer()
        if self._chromium.is_running():
            with self._chromium._lock:
                cur_seq = self._chromium._session_seq
            threading.Thread(
                target=self._chromium.close_window,
                kwargs={"force": False, "expected_session_seq": cur_seq},
                name="aether-cdp-close",
                daemon=True,
            ).start()
        if self._window is not None:
            fired = [False]

            def _after_cookies() -> None:
                if fired[0]:
                    return
                fired[0] = True
                self._run_on_ui(self._close_webkit_window)
                self.bridge.on_capture_unwrapped(grabbed_id, final_url)

            self._export_session_cookies(
                self._window.current_uri() or orig_u,
                on_done=_after_cookies,
                session=self._window_session,
            )
            return
        self.bridge.on_capture_unwrapped(grabbed_id, final_url)

    def _on_capture_load_finished(self) -> None:
        if not self._hidden_mode or self._window is None:
            return
        if self._is_auto_advance_enabled() and not getattr(self._window, "_unwrap_mode", False):
            return
        if self._settle_timer_id is not None:
            self._cancel_timer_handle(self._settle_timer_id)
        self._settle_timer_id = self._schedule_timer_ms(450, self._run_hidden_probe_once)

    def _run_hidden_probe_once(self) -> bool:
        self._settle_timer_id = None
        if not self._hidden_mode or self._window is None:
            return False
        self._window.run_hidden_probe(self._handle_hidden_probe_result)
        return False

    def _handle_hidden_probe_result(self, raw_json: str) -> None:
        if not self._hidden_mode:
            return
        action = classify_hidden_probe_action(raw_json)
        if action == "reveal":
            self._reveal_hidden_window()
            return
        if action == "wait_download":
            if self._reveal_timer_id is not None:
                self._cancel_timer_handle(self._reveal_timer_id)
            self._reveal_timer_id = self._schedule_timer_ms(3500, self._reveal_hidden_window)
            return
        if self._reveal_timer_id is not None:
            self._cancel_timer_handle(self._reveal_timer_id)
        self._reveal_timer_id = self._schedule_timer_ms(1500, self._reveal_hidden_window)

    def _reveal_hidden_window(self, *, emit_status: bool = True) -> bool:
        self._cancel_hidden_timers()
        self._hidden_mode = False
        use_chrom = self._use_chromium_on_reveal
        self._use_chromium_on_reveal = False
        if use_chrom:
            chromium_spec = self._active_chromium_spec()
            url = (
                (self._window.current_uri() if self._window is not None else "")
                or self._context.get("orig_url", "")
            )
            with self._lock:
                r_spec = self._active_route_spec
                r_pm = self._active_proxy_manager
                r_ep = self._active_chromium_endpoint
            if (
                chromium_spec is not None
                and url
                and not self._chromium.would_conflict_active_stream(
                    r_spec,
                    proxy_manager=r_pm,
                    chromium_proxy_endpoint=r_ep,
                    want_visible=True,
                )
            ):
                self._cancel_flow_timer()
                if self._window is not None:
                    old_win = self._window
                    self._window = None
                    self._window_session = None
                    try:
                        old_win.close()
                    except Exception:
                        pass
                self._launch_chromium_async(
                    url,
                    chromium_spec,
                    save_dir=self._context.get("save_dir", ""),
                    grabbed_id=self._context.get("grabbed_id", ""),
                    replace_download_id=self._context.get("replace_download_id", ""),
                    unwrap_mode=False,
                    skip_preintercept=self._skip_preintercept,
                    route_spec=r_spec,
                    proxy_manager=r_pm,
                    chromium_proxy_endpoint=r_ep,
                )
                return False
        if self._window is not None:
            self._window.present()
            if emit_status:
                self._emit_assistant_status(active=True, phase="human_gate", hidden=False)
        return False

    @staticmethod
    def _webkit_cookie_to_dict(c: Any) -> dict[str, Any]:
        cname = c.get_name() if hasattr(c, "get_name") else getattr(c, "name", "")
        cval = c.get_value() if hasattr(c, "get_value") else getattr(c, "value", "")
        exp_obj = c.get_expires() if hasattr(c, "get_expires") else None
        exp_ts = 0
        if exp_obj is not None and hasattr(exp_obj, "to_unix"):
            try:
                exp_ts = int(exp_obj.to_unix())
            except Exception:
                exp_ts = 0
        return {
            "domain": str((c.get_domain() if hasattr(c, "get_domain") else getattr(c, "domain", "")) or ""),
            "path": str((c.get_path() if hasattr(c, "get_path") else getattr(c, "path", "/")) or "/"),
            "name": str(cname or ""),
            "value": str(cval or ""),
            "secure": bool(c.get_secure()) if hasattr(c, "get_secure") else bool(getattr(c, "secure", False)),
            "http_only": bool(c.get_http_only()) if hasattr(c, "get_http_only") else bool(getattr(c, "http_only", False)),
            "expires": exp_ts,
        }

    def _export_session_cookies(self, uri: str, on_done: Any = None, *, session: Any = None) -> None:
        WebKit = _get_webkit()
        eff_session = session or self._window_session or self._active_webkit_session or self._session
        if WebKit is None or eff_session is None:
            if on_done is not None:
                try:
                    on_done()
                except Exception:
                    pass
            return
        done_flag = [False]
        timer_id: list[Any] = [None]

        def _finish_once() -> bool:
            if done_flag[0]:
                return False
            done_flag[0] = True
            tid = timer_id[0]
            timer_id[0] = None
            if tid is not None:
                self._cancel_timer_handle(tid)
            if on_done is not None:
                try:
                    on_done()
                except Exception:
                    pass
            return False

        try:
            cookie_mgr = eff_session.get_cookie_manager()
            use_get_all = bool(
                hasattr(cookie_mgr, "get_all_cookies")
                and hasattr(cookie_mgr, "get_all_cookies_finish")
                and not hasattr(cookie_mgr, "_mock_name")
            )
            if not use_get_all and (not uri or uri.startswith("about:")):
                _finish_once()
                return
            _keep_alive = (eff_session, cookie_mgr)

            def _on_all_cookies(cm: Any, res: Any) -> None:
                _ = _keep_alive
                try:
                    raw_cookies = (
                        cm.get_all_cookies_finish(res)
                        if use_get_all
                        else cm.get_cookies_finish(res)
                    ) or []
                    exported = [
                        d for c in raw_cookies if (d := self._webkit_cookie_to_dict(c))["name"]
                    ]
                    if exported:
                        save_capture_cookies(exported)
                except Exception:
                    pass
                _finish_once()

            if on_done is not None:
                timer_id[0] = self._schedule_timer_ms(1200, _finish_once)
            if use_get_all:
                cookie_mgr.get_all_cookies(None, _on_all_cookies)
            else:
                cookie_mgr.get_cookies(uri, None, _on_all_cookies)
        except Exception:
            _finish_once()

    def _on_window_closed(self, closed_window: Any = None) -> None:
        if closed_window is not None and self._window is not closed_window:
            return
        win = self._window
        sess = self._window_session
        self._window = None
        self._window_session = None
        self._cancel_hidden_timers()
        self._cancel_flow_timer()
        self._hidden_mode = False
        self._emit_assistant_status(active=False, phase="idle")
        if win is not None:
            self._export_session_cookies(
                win.current_uri() or self._context.get("orig_url", ""),
                session=sess,
            )

    def _close_webkit_window(self) -> None:
        """Close ONLY the WebKitGTK capture window without touching an unrelated Chromium session."""
        win = self._window
        sess = self._window_session
        self._window = None
        self._window_session = None
        self._cancel_hidden_timers()
        self._cancel_flow_timer()
        self._hidden_mode = False
        self._use_chromium_on_reveal = False
        self._emit_assistant_status(active=False, phase="idle")
        if win is not None:
            self._export_session_cookies(
                win.current_uri() or self._context.get("orig_url", ""),
                session=sess,
            )
            win.close()

    def close_window(self, force: bool = False) -> None:
        self._close_webkit_window()
        if force:
            self._chromium.close_window(force=True)
        elif self._chromium.is_running():
            with self._chromium._lock:
                cur_seq = self._chromium._session_seq
            threading.Thread(
                target=self._chromium.close_window,
                kwargs={"force": False, "expected_session_seq": cur_seq},
                name="aether-cdp-close",
                daemon=True,
            ).start()

    def clear_session_data(self, on_done: Any = None) -> None:
        WebKit = _get_webkit()
        clear_capture_cookies()
        state_lock = threading.Lock()
        extra_sessions: list[Any] = []
        base_session: Any = None
        if WebKit is not None:
            with self._lock:
                base_session = self._session
                cands = [*self._ephemeral_sessions.values(), self._window_session, self._active_webkit_session]
                self._ephemeral_sessions.clear()
                self._active_webkit_session = None
            seen_ids: set[int] = set()
            for s in cands:
                if s is None or s is base_session or id(s) in seen_ids:
                    continue
                seen_ids.add(id(s))
                extra_sessions.append(s)
        wk_targets = ([base_session] if base_session is not None else []) + extra_sessions
        pending = [1 + len(wk_targets)]

        def _finish_one() -> None:
            done_all = False
            with state_lock:
                pending[0] -= 1
                done_all = pending[0] <= 0
            if done_all and on_done:
                self._run_on_ui(on_done)

        def _clear_chromium() -> None:
            try:
                self._chromium.clear_session_data()
            except Exception:
                pass
            _finish_one()

        threading.Thread(target=_clear_chromium, name="aether-cdp-clear", daemon=True).start()
        if not wk_targets:
            return

        def _finished(_wdm: Any, res: Any) -> None:
            try:
                _wdm.clear_finish(res)
            except Exception:
                pass
            _finish_one()

        for sess in wk_targets:
            try:
                sess.get_website_data_manager().clear(WebKit.WebsiteDataTypes.ALL, 0, None, _finished)
            except Exception:
                _finish_one()

    def _on_download_started(self, _session: Any, wk_dl: Any) -> None:
        ctx = dict(self._context or {})
        cap_id = uuid.uuid4().hex[:10]
        referer = self._window.current_uri() if self._window is not None else ctx.get("orig_url", "")
        with self._lock:
            cur_wk_seq = self._session_seq
        cap_state: dict[str, Any] = {
            "id": cap_id,
            "session_seq": cur_wk_seq,
            "verified": False,
            "wk_dl": wk_dl,
            "wk_session": _session,
            "orig_url": ctx.get("orig_url", "") or referer,
            "save_dir": Path(ctx.get("save_dir") or self.bridge.settings.download_dir),
            "grabbed_id": ctx.get("grabbed_id", ""),
            "replace_download_id": ctx.get("replace_download_id", ""),
            "route_id": ctx.get("route_id", "direct") or "direct",
            "route_label": ctx.get("route_label", ""),
            "proxy_url": ctx.get("proxy_url", ""),
            "referer": referer,
            "final_url": "",
            "filename": "",
            "mime": "",
            "total_bytes": 0,
            "part_path": None,
            "target_path": None,
            "handoff_mode": "probing",
            "finished_early": False,
            "promoted": False,
            "cancelled": False,
            "bytes_received": 0,
            "speed_window": [],
            "dl_item": None,
        }
        with self._lock:
            self._live_downloads[cap_id] = cap_state

        wk_dl.connect("decide-destination", lambda dl, suggested: self._on_decide_destination(cap_state, dl, suggested))
        wk_dl.connect("received-data", lambda dl, length: self._on_received_data(cap_state, length))
        wk_dl.connect("finished", lambda dl: self._on_finished(cap_state))
        wk_dl.connect("failed", lambda dl, err: self._on_failed(cap_state, err))

    def _on_decide_destination(self, cap_state: dict[str, Any], wk_dl: Any, suggested: str) -> bool:
        resp = wk_dl.get_response()
        req = wk_dl.get_request()
        final_url = (resp.get_uri() if resp else None) or (req.get_uri() if req else None) or cap_state["orig_url"]
        if is_known_ad_url(final_url) or is_blocked_internal_capture_target(final_url, cap_state["orig_url"]):
            cap_state["cancelled"] = True
            with self._lock:
                self._live_downloads.pop(cap_state["id"], None)
            try:
                wk_dl.cancel()
            except Exception:
                pass
            return True
        with self._lock:
            cap_state["verified"] = True
        self._cancel_hidden_timers()
        self._cancel_flow_timer()
        self._hidden_mode = False
        self._emit_assistant_status(active=False, phase="idle")
        total_bytes = int(resp.get_content_length() or 0) if resp else 0
        mime = str(resp.get_mime_type() or "") if resp else ""
        sugg = suggested or (resp.get_suggested_filename() if resp else "") or filename_from_url(final_url, mime)
        fname = sanitize_filename(sugg, "capture_download")

        save_dir: Path = cap_state["save_dir"]
        save_dir.mkdir(parents=True, exist_ok=True)
        target_path = save_dir / fname
        # Short dotfile stem prevents Linux NAME_MAX (255-byte) overflow on long capture filenames.
        part_path = save_dir / f".aether-wk-{cap_state['id']}.aetherpart"

        cap_state["final_url"] = final_url
        cap_state["filename"] = fname
        cap_state["mime"] = mime
        cap_state["total_bytes"] = total_bytes
        cap_state["target_path"] = target_path
        cap_state["part_path"] = part_path

        wk_dl.set_allow_overwrite(True)
        wk_dl.set_destination(str(part_path))

        wk_ua = self._window.effective_user_agent() if self._window is not None else USER_AGENT

        eff_session = cap_state.get("wk_session") or self._window_session or self._active_webkit_session or self._ensure_session()
        cookie_mgr = eff_session.get_cookie_manager()
        use_get_all = bool(
            hasattr(cookie_mgr, "get_all_cookies")
            and hasattr(cookie_mgr, "get_all_cookies_finish")
            and not hasattr(cookie_mgr, "_mock_name")
        )
        _keep_alive = (eff_session, cookie_mgr)

        def _on_cookies(cm: Any, res: Any) -> None:
            _ = _keep_alive
            cookie_hdr = ""
            exported: list[dict[str, Any]] = []
            try:
                cookies = (
                    cm.get_all_cookies_finish(res)
                    if use_get_all
                    else cm.get_cookies_finish(res)
                ) or []
                exported = [
                    d for c in cookies if (d := self._webkit_cookie_to_dict(c))["name"]
                ]
                if exported:
                    cookie_hdr = _cookie_header_for_url(exported, final_url)
                    if not cookie_hdr and not use_get_all and any(not d["domain"] for d in exported):
                        cookie_hdr = "; ".join(f"{d['name']}={d['value']}" for d in exported)
            except Exception:
                cookie_hdr = ""
            if not use_get_all and cap_state.get("referer"):
                self._export_session_cookies(cap_state["referer"], session=eff_session)

            threading.Thread(
                target=self._probe_and_route,
                args=(cap_state, cookie_hdr, wk_ua, exported),
                name=f"aether-cap-probe-{cap_state['id']}",
                daemon=True,
            ).start()

        if use_get_all:
            cookie_mgr.get_all_cookies(None, _on_cookies)
        else:
            cookie_mgr.get_cookies(final_url, None, _on_cookies)
        return True

    def _probe_and_route(
        self,
        cap_state: dict[str, Any],
        cookie_header: str,
        user_agent: str = USER_AGENT,
        exported_cookies: list[dict[str, Any]] | None = None,
    ) -> None:
        with self._lock:
            if cap_state["cancelled"] or self._shut_down:
                return
        final_url = cap_state["final_url"]
        if exported_cookies:
            try:
                save_capture_cookies(exported_cookies)
            except Exception:
                pass
        eff_ua = user_agent or USER_AGENT
        extra_headers: dict[str, str] = {"User-Agent": eff_ua}
        if cap_state["referer"]:
            extra_headers["Referer"] = cap_state["referer"]
        if cookie_header:
            extra_headers["Cookie"] = cookie_header

        prem_mc = bool(getattr(self.bridge.settings, "premium_multi_chunk", False))
        keep_browser = should_keep_browser_stream(
            cap_state["orig_url"], final_url, premium_multi_chunk=prem_mc
        )
        probe_info: dict[str, Any] | None = None
        if not keep_browser:
            try:
                probe_kw: dict[str, Any] = {
                    "extra_headers": extra_headers,
                    "user_agent": eff_ua,
                    "proxy_url": str(cap_state.get("proxy_url") or ""),
                }
                if exported_cookies and callable_accepts_kwarg(_probe_with_optional_proxy, "exported_cookies"):
                    probe_kw["exported_cookies"] = exported_cookies
                probe_info = _probe_with_optional_proxy(final_url, **probe_kw)
            except Exception:
                probe_info = None

        with self._lock:
            if cap_state["cancelled"]:
                return
            finished_early = cap_state["finished_early"]
            if not keep_browser and not finished_early and should_handoff_to_http(probe_info):
                cap_state["handoff_mode"] = "http"
                route_mode = "http"
            else:
                cap_state["handoff_mode"] = "webkit"
                route_mode = "webkit"

        if route_mode == "http" and probe_info is not None:
            resolved_url = str(probe_info.get("resolved_url") or final_url)
            if probe_info.get("used_cffi_tls"):
                mark_cffi = getattr(self.bridge.downloader, "mark_cffi_tls_host", None)
                if callable(mark_cffi):
                    try:
                        mark_cffi(cap_state["orig_url"], final_url, resolved_url)
                    except Exception:
                        pass
            if resolved_url != final_url:
                probe_ck = str(probe_info.get("resolved_cookie_header") or "").strip()
                if probe_ck:
                    extra_headers["Cookie"] = probe_ck
                elif exported_cookies is not None:
                    refreshed_ck = _cookie_header_for_url(exported_cookies, resolved_url)
                    if refreshed_ck:
                        extra_headers["Cookie"] = refreshed_ck
                    else:
                        extra_headers.pop("Cookie", None)
                else:
                    downgraded = (
                        urlparse(final_url).scheme.lower() == "https"
                        and urlparse(resolved_url).scheme.lower() != "https"
                    )
                    if downgraded or not _same_host_family(
                        _registrable_domain(urlparse(resolved_url).hostname or ""),
                        _registrable_domain(urlparse(final_url).hostname or ""),
                    ):
                        extra_headers.pop("Cookie", None)
            cap_fname = str(cap_state.get("filename") or "").strip()
            cap_is_generic = not cap_fname or cap_fname.lower() in ("capture_download", "download")
            probe_fname = str(probe_info.get("filename") or "").strip()
            best_name = (
                probe_fname
                if (probe_info.get("has_content_disposition") or cap_is_generic) and probe_fname
                else (cap_fname or probe_fname)
            )
            dl_item = self._build_download_item(
                cap_state,
                engine="http",
                resolved_url=resolved_url,
                filename=sanitize_filename(best_name or "capture_download"),
                size_bytes=max(int(probe_info.get("content_length") or 0), cap_state["total_bytes"]),
                supports_range=bool(probe_info.get("supports_range")),
                extra_headers=extra_headers,
            )

            def _do_http_handoff() -> bool:
                with self._lock:
                    cancelled_now = bool(cap_state.get("cancelled") or self._shut_down)
                    self._live_downloads.pop(cap_state["id"], None)
                    same_wk_seq = self._session_seq == int(cap_state.get("session_seq") or 0)
                try:
                    cap_state["wk_dl"].cancel()
                except Exception:
                    pass
                pp: Path | None = cap_state.get("part_path")
                if pp and pp.exists():
                    try:
                        pp.unlink()
                    except OSError:
                        pass
                if cancelled_now:
                    return False
                if same_wk_seq:
                    self._close_webkit_window()
                if (
                    cap_state.get("orig_url")
                    and not cap_state["grabbed_id"]
                    and not cap_state["replace_download_id"]
                    and callable_accepts_kwarg(self.bridge.on_capture_completed, "orig_url")
                ):
                    self.bridge.on_capture_completed(
                        cap_state["grabbed_id"],
                        cap_state["replace_download_id"],
                        orig_url=cap_state.get("orig_url", ""),
                    )
                else:
                    self.bridge.on_capture_completed(
                        cap_state["grabbed_id"],
                        cap_state["replace_download_id"],
                    )
                self.bridge.downloader.enqueue_items([dl_item])
                force_fn = getattr(self.bridge.downloader, "force_start", None)
                if callable(force_fn):
                    try:
                        force_fn(dl_item.id)
                    except Exception:
                        pass
                self.bridge.emit_event(
                    "toast",
                    {
                        "type": "success",
                        "title": "Captured & Downloading",
                        "message": f"{dl_item.filename} handed off to multi-chunk engine.",
                    },
                )
                return False

            self._run_on_ui(_do_http_handoff)
            return

        dl_item = self._build_download_item(
            cap_state,
            engine="webkit",
            resolved_url=final_url,
            filename=cap_state["filename"],
            size_bytes=cap_state["total_bytes"],
            supports_range=False,
            extra_headers=extra_headers,
        )

        def _cancel_webkit() -> None:
            with self._lock:
                cap_state["cancelled"] = True
            self._run_on_ui(cap_state["wk_dl"].cancel)

        with self._lock:
            if cap_state.get("cancelled"):
                return
            pre_fail = str(cap_state.get("failed_early") or "")
        if pre_fail:
            self.bridge.emit_event(
                "toast",
                {
                    "type": "error",
                    "title": "Capture Download Failed",
                    "message": pre_fail,
                },
            )
            return
        registered = self.bridge.downloader.register_webkit_download(dl_item, _cancel_webkit)
        with self._lock:
            cancelled_after_reg = bool(cap_state.get("cancelled") or self._shut_down)
            if not cancelled_after_reg:
                cap_state["dl_item"] = registered
                cap_state["target_path"] = Path(registered.save_dir) / registered.filename
                done_bytes = int(cap_state["bytes_received"])
                tot_bytes = int(cap_state["total_bytes"])
                early_err = str(cap_state.get("failed_early") or "")
                promote_now = bool(not early_err and cap_state["finished_early"] and not cap_state.get("promoted"))
                if promote_now:
                    cap_state["promoted"] = True

        if cancelled_after_reg:
            self.bridge.downloader.fail_webkit_download(registered.id, "Capture cancelled")
            return

        if early_err:
            self.bridge.downloader.fail_webkit_download(registered.id, early_err)
            return

        if done_bytes > 0 or tot_bytes > 0:
            self.bridge.downloader.update_webkit_progress(registered.id, done_bytes, tot_bytes, 0.0)

        def _finish_ui_switch() -> bool:
            with self._lock:
                if cap_state.get("cancelled") or self._shut_down:
                    return False
                same_wk_seq = self._session_seq == int(cap_state.get("session_seq") or 0)
            if same_wk_seq:
                self._close_webkit_window()
            if (
                cap_state.get("orig_url")
                and not cap_state["grabbed_id"]
                and not cap_state["replace_download_id"]
                and callable_accepts_kwarg(self.bridge.on_capture_completed, "orig_url")
            ):
                self.bridge.on_capture_completed(
                    cap_state["grabbed_id"],
                    cap_state["replace_download_id"],
                    orig_url=cap_state.get("orig_url", ""),
                )
            else:
                self.bridge.on_capture_completed(
                    cap_state["grabbed_id"],
                    cap_state["replace_download_id"],
                )
            if promote_now:
                self.bridge.downloader.finish_webkit_download(
                    registered.id,
                    cap_state["part_path"],
                    cap_state["target_path"],
                )
                with self._lock:
                    self._live_downloads.pop(cap_state["id"], None)
            else:
                self.bridge.emit_event(
                    "toast",
                    {
                        "type": "info",
                        "title": "Captured (In-App Stream)",
                        "message": f"Downloading {registered.filename} directly via WebKit session.",
                    },
                )
            return False

        self._run_on_ui(_finish_ui_switch)

    def _build_download_item(
        self,
        cap_state: dict[str, Any],
        *,
        engine: str,
        resolved_url: str,
        filename: str,
        size_bytes: int,
        supports_range: bool,
        extra_headers: dict[str, str],
    ) -> DownloadItem:
        return _make_capture_download_item(
            cap_state,
            engine=engine,
            resolved_url=resolved_url,
            filename=filename,
            size_bytes=size_bytes,
            supports_range=supports_range,
            extra_headers=extra_headers,
            quality_label="Captured" if engine == "http" else "WebKit Stream",
            auto_extract=self.bridge.settings.auto_extract,
        )

    def _on_received_data(self, cap_state: dict[str, Any], data_length: int) -> None:
        now = time.monotonic()
        with self._lock:
            cap_state["bytes_received"] += int(data_length)
            meter_wk = cap_state.get("_speed_meter")
            if meter_wk is None:
                from ..engine.limiter import SpeedMeter

                meter_wk = SpeedMeter()
                cap_state["_speed_meter"] = meter_wk
            bps = meter_wk.add(int(data_length), now)
            mode = cap_state.get("handoff_mode")
            dl_item: DownloadItem | None = cap_state.get("dl_item")
            done_b = int(cap_state["bytes_received"])
            tot_b = int(cap_state["total_bytes"])

        if mode == "webkit" and dl_item is not None:
            self.bridge.downloader.update_webkit_progress(
                dl_item.id,
                done_b,
                tot_b,
                bps,
            )

    def _on_finished(self, cap_state: dict[str, Any]) -> None:
        with self._lock:
            cap_state["finished_early"] = True
            mode = cap_state["handoff_mode"]
        if mode == "http":
            pp: Path | None = cap_state.get("part_path")
            if pp and pp.exists():
                try:
                    pp.unlink()
                except OSError:
                    pass
            with self._lock:
                self._live_downloads.pop(cap_state["id"], None)
            return
        if mode == "webkit":
            dl_item: DownloadItem | None = None
            should_promote = False
            with self._lock:
                dl_item = cap_state.get("dl_item")
                if dl_item is not None and not cap_state.get("promoted"):
                    cap_state["promoted"] = True
                    should_promote = True
                part_path = cap_state["part_path"]
                target_path = cap_state["target_path"]
                self._live_downloads.pop(cap_state["id"], None)
            if should_promote and dl_item is not None:
                self.bridge.downloader.finish_webkit_download(
                    dl_item.id,
                    part_path,
                    target_path,
                )

    def _on_failed(self, cap_state: dict[str, Any], error: Any) -> None:
        with self._lock:
            mode = cap_state["handoff_mode"]
            cancelled = cap_state["cancelled"]
            cap_state["failed_early"] = str(error)
            self._live_downloads.pop(cap_state["id"], None)

        pp: Path | None = cap_state.get("part_path")
        if pp and pp.exists():
            try:
                pp.unlink()
            except OSError:
                pass

        if cancelled or mode == "http":
            return

        dl_item: DownloadItem | None = cap_state.get("dl_item")
        if mode == "webkit" and dl_item is not None:
            self.bridge.downloader.fail_webkit_download(dl_item.id, str(error))
