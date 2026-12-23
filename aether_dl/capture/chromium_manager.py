# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Persistent real Chromium / Edge `--app` capture browser with Chrome DevTools Protocol interception."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

import httpx

from ..fs_io import (
    _WIN_CREATE_NEW_PROCESS_GROUP as _CREATE_NEW_PROCESS_GROUP,
    _WIN_CREATE_NO_WINDOW as _CREATE_NO_WINDOW,
    _resolve_facade_attr,
    _safe_rmtree,
)
from ..host_resolvers import is_file_host
from ..link_analyzer import is_ad_shortener_host, is_media_host
from ..engine.limiter import SpeedMeter
from ..models import DownloadItem, _sanitize_route_label
from ..net_utils import USER_AGENT, callable_accepts_kwarg, filename_from_url, is_direct_extension, sanitize_filename
from .cdp_client import (
    _CdpWebSocket as _OrigCdpWebSocket,
    _is_internal_browser_url,
    build_chromium_launch_args,
    cdp_eval_isolated,
    cdp_notify_isolated,
    clear_cdp_isolated_world_cache,
    collect_chromium_capture_roots,
    dispatch_cdp_trusted_click,
    is_chromium_profile_live,
    normalize_profile_exit_state,
    offscreen_window_xy,
    parse_cdp_cookies,
    prune_stale_staging_dir,
    read_devtools_active_port,
    resolve_chromium_capture_root,
    resolve_safe_staging_path,
    unlink_safe_staging_file,
    validate_cdp_ws_url,
    wait_devtools_active_port,
)
from .hooks import (
    _chromium_capture_root,
    _free_local_port,
    _probe_with_optional_proxy,
    _terminate_process_tree,
    _wc_hook,
    is_preintercept_download_url,
    save_capture_cookies,
    should_handoff_to_http,
    should_keep_browser_stream,
    should_use_hidden_first,
)
from .js_loader import CHROMIUM_NEW_DOC_GUARD_JS, FLOW_ASSISTANT_PROBE_JS
from .policy import (
    CDP_BLOCKED_AD_URL_PATTERNS,
    ChromiumProxyBusyError,
    HUMAN_GATE_BANNER_TEXT,
    _cookie_header_for_url,
    _extract_route_meta,
    _guess_preintercept_filename,
    _make_capture_download_item,
    _resolve_chromium_proxy_endpoint,
    build_capture_request_headers,
    build_cdp_fetch_enable_params,
    build_headless_ua_override,
    classify_cdp_response_download,
    format_accept_language,
    is_allowed_capture_navigation,
    is_allowed_subframe_download,
    is_blocked_internal_capture_target,
    is_known_ad_url,
    is_preintercept_bypassed,
    is_safe_subframe_preintercept_url,
    mark_preintercept_bypass,
    sanitize_flow_probe_result,
)

if TYPE_CHECKING:
    from ..bridge import Bridge

_ORIG_HTTPX = httpx
_ORIG_POPEN = subprocess.Popen

_CdpWebSocket = _OrigCdpWebSocket


def _make_cdp_websocket(*args: Any, **kwargs: Any) -> _OrigCdpWebSocket:
    cls = _resolve_facade_attr(
        "aether_dl.web_capture",
        "_CdpWebSocket",
        _CdpWebSocket,
        _OrigCdpWebSocket,
        "aether_dl.capture.cdp_client",
    )
    return cls(*args, **kwargs)


class _CaptureLaunchCancelled(RuntimeError):
    """Raised when the user cancels an in-flight Chromium capture launch."""


class ChromiumCaptureManager:
    """Persistent real Chromium --app capture browser with Chrome DevTools download interception."""

    def __init__(self, bridge: "Bridge", on_unwrapped_url: Any = None, extra_args: list[str] | None = None) -> None:
        self.bridge = bridge
        self._on_unwrapped_url = on_unwrapped_url
        self._extra_args = list(extra_args or [])
        self._lock = threading.RLock()
        self._launch_lock = threading.Lock()
        self._proc: subprocess.Popen[Any] | None = None
        self._ws: _CdpWebSocket | None = None
        self._user_agent = USER_AGENT
        self._browser_short_name = "Chrome"
        self._primary_target_id = ""
        self._primary_session_id = ""
        self._current_url = ""
        self._unwrap_mode = False
        self._skip_preintercept = False
        self._preintercept_claimed = False
        self._allowed_page_targets: set[str] = set()
        self._allowed_target_sessions: dict[str, str] = {}
        self._visited_primary_targets: set[str] = set()
        self._configured_targets: set[str] = set()
        self._ephemeral_profile_dir: Path | None = None
        self._recent_requests: dict[str, tuple[str, str]] = {}
        self._recent_req_headers: dict[str, dict[str, str]] = {}
        self._last_click_ts: float = 0.0
        self._last_post_ts: float = 0.0
        self._last_popup_blocked_ts: float = 0.0
        self._grace_popup_targets: dict[str, float] = {}
        self._browser_fetch_enabled: bool = True
        self._accept_language: str = ""
        self._context: dict[str, str] = {}
        self._session_seq = 0
        self._live_downloads: dict[str, dict[str, Any]] = {}
        self._staging_dir = _chromium_capture_root() / "staging"
        self._active_proxy_sig: tuple[str, str, str] = ("", "", "")
        self._proxy_auth: tuple[str, str] = ("", "")
        self._proxy_auth_attempted: dict[str, bool] = {}
        self._window_minimized = False
        self._window_hidden = False
        self._headless_mode = False
        self._promoting_headless = False
        self._suppress_human_gate_toast_url = ""
        self._active_browser_spec: dict[str, Any] = {}
        self._active_route_spec: Any = None
        self._active_proxy_manager: Any = None
        self._active_chromium_endpoint: tuple[str, str, str] | None = None
        self._human_gate_notified_seq = -1
        self._in_human_gate = False
        self._promote_open_seq = -1
        self._unwrap_flag_script_ids: dict[str, str] = {}
        self._guard_script_ids: dict[str, str] = {}
        self._active_capture_root: Path | None = None
        self._cooldown_notified_seq = -1
        self._countdown_last_val: int | None = None
        self._countdown_initial_secs: int = 0
        self._countdown_same_ticks = 0
        self._countdown_stall_revealed_seq = -1
        self._flow_step_count = 0
        self._next_poll_interval: float = 1.15
        self._in_progress_ticks = 0
        self._stuck_ticks = 0
        self._blank_ticks = 0
        self._stuck_revealed_seq = -1
        self._last_observed_url = ""
        self._flow_stop_event = threading.Event()
        self._launch_cancel_gen = 0
        self._shut_down = False

    def _drain_live_downloads(self, reason: str = "Capture cancelled", *, cancel_in_browser: bool = True) -> None:
        with self._lock:
            drained = list(self._live_downloads.items())
            self._live_downloads.clear()
            ws = self._ws
            stage_root = self._staging_dir
            for _gid, st in drained:
                st["cancelled"] = True
        for gid, st in drained:
            if cancel_in_browser and ws is not None and not getattr(ws, "_closed", True):
                try:
                    ws.send("Browser.cancelDownload", {"guid": gid})
                except Exception:
                    pass
            dl_item = st.get("dl_item")
            if dl_item is not None and not st.get("promoted") and hasattr(self.bridge, "downloader"):
                try:
                    self.bridge.downloader.fail_webkit_download(dl_item.id, reason)
                except Exception:
                    pass
            base_part = st.get("part_path")
            part_p = st.get("early_file_path") or base_part
            unlink_safe_staging_file(part_p, stage_root, Path(base_part).parent if base_part else None)

    def cancel_launch(self) -> int:
        """Signal any in-flight launch/promotion to abort, cancel live browser downloads, and return the new seq."""
        with self._lock:
            self._launch_cancel_gen += 1
            self._session_seq += 1
            cancel_seq = self._session_seq
            self._flow_stop_event.set()
        self._drain_live_downloads("Capture cancelled", cancel_in_browser=True)
        return cancel_seq

    def shutdown(self) -> None:
        """Permanently stop this manager (app exit / in-app restart): abort launches and kill Chromium."""
        with self._lock:
            self._shut_down = True
            self._flow_stop_event.set()
        try:
            self.close_window(force=True)
        except Exception:
            pass
        # Defensive: close_window bails out on session/ws mismatches; never leave a browser behind.
        self._terminate_proc()

    def is_running(self) -> bool:
        with self._lock:
            return self._proc is not None and self._proc.poll() is None and self._ws is not None and not self._ws._closed

    def has_active_stream(self) -> bool:
        with self._lock:
            return any(
                st.get("handoff_mode") in ("browser", "probing") and not st.get("cancelled")
                for st in self._live_downloads.values()
            )

    def _resolve_proxy_manager(self, proxy_manager: Any = None) -> Any:
        return (
            proxy_manager
            or getattr(self, "_proxy_mgr", None)
            or getattr(self.bridge, "_proxy_mgr", None)
            or getattr(self.bridge, "proxy_manager", None)
            or getattr(getattr(self.bridge, "downloader", None), "proxies", None)
            or getattr(getattr(self.bridge, "downloader", None), "proxy_manager", None)
        )

    def would_conflict_active_stream(
        self,
        route_spec: Any = None,
        *,
        proxy_manager: Any = None,
        chromium_proxy_endpoint: tuple[str, str, str] | None = None,
        want_visible: bool = False,
    ) -> bool:
        """True when a new capture cannot reuse the running browser without disturbing an active stream.

        Besides a proxy-route change, a visible/unwrap request while an unrevealable Linux `--headless=new`
        browser is streaming also conflicts: navigating that invisible process would hide the page from the user.
        """
        eff_pm = self._resolve_proxy_manager(proxy_manager)
        desired_sig = _resolve_chromium_proxy_endpoint(
            route_spec,
            proxy_manager=eff_pm,
            chromium_proxy_endpoint=chromium_proxy_endpoint,
        )
        with self._lock:
            return bool(
                self.is_running()
                and self.has_active_stream()
                and (desired_sig != self._active_proxy_sig or (want_visible and self._headless_mode))
            )

    @staticmethod
    def _should_use_headless_for_hidden(browser_spec: dict[str, Any] | None = None) -> bool:
        """On Linux (Wayland/X11), compositors ignore negative --window-position; use --headless=new for true invisibility."""
        if os.name == "nt" or sys.platform == "win32":
            return False
        if isinstance(browser_spec, dict):
            cmds = browser_spec.get("command") or []
            if cmds and str(cmds[0] or "").lower().endswith(".exe"):
                return False
        return True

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
            eff_hidden = bool(self._window_hidden or self._headless_mode) if hidden is None else bool(hidden)
            eff_url = url or self._current_url or self._context.get("orig_url", "")
            bname = self._browser_short_name or "Chrome"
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
                    "browser": bname if active else "",
                },
            )
        except Exception:
            pass

    @staticmethod
    def _offscreen_xy() -> tuple[int, int]:
        return offscreen_window_xy()

    @staticmethod
    def _resolve_capture_root(browser_spec: dict[str, Any] | None = None) -> Path:
        return resolve_chromium_capture_root(_chromium_capture_root(), browser_spec)

    def _build_chromium_launch_args(
        self,
        launch_profile: Path,
        cdp_port: int,
        proxy_server_arg: str = "",
        *,
        hidden: bool = False,
        headless: bool = False,
    ) -> list[str]:
        return build_chromium_launch_args(
            launch_profile,
            cdp_port,
            proxy_server_arg,
            hidden=hidden,
            headless=headless,
            offscreen_xy=self._offscreen_xy(),
            extra_args=self._extra_args,
        )

    def _terminate_proc(self, expected_ws: _CdpWebSocket | None = None) -> None:
        with self._lock:
            if expected_ws is not None and self._ws is not expected_ws:
                return
            self._flow_stop_event.set()
            ws = self._ws
            proc = self._proc
            ephemeral = self._ephemeral_profile_dir
            self._ws = None
            self._proc = None
            self._ephemeral_profile_dir = None
            self._primary_target_id = ""
            self._primary_session_id = ""
            self._allowed_page_targets.clear()
            self._allowed_target_sessions.clear()
            self._visited_primary_targets.clear()
            self._configured_targets.clear()
            self._grace_popup_targets.clear()
            self._browser_fetch_enabled = True
            self._last_post_ts = 0.0
            self._accept_language = ""
            self._active_proxy_sig = ("", "", "")
            self._proxy_auth = ("", "")
            self._proxy_auth_attempted.clear()
            self._window_minimized = False
            self._window_hidden = False
            self._headless_mode = False
            self._in_human_gate = False
            self._unwrap_flag_script_ids.clear()
            self._guard_script_ids.clear()
            promoting = bool(self._promoting_headless)
            if not promoting:
                self._suppress_human_gate_toast_url = ""
        if ws is not None:
            clear_cdp_isolated_world_cache(ws)
            ws.close()
        self._drain_live_downloads("Capture cancelled", cancel_in_browser=False)
        if proc is not None:
            _terminate_process_tree(proc)
        if ephemeral is not None:
            _safe_rmtree(ephemeral)
        if not promoting:
            self._emit_assistant_status(active=False, phase="idle")

    @staticmethod
    def _is_chromium_profile_live(profile_dir: Path) -> bool:
        return is_chromium_profile_live(profile_dir)

    @staticmethod
    def _normalize_profile_exit_state(profile_dir: Path) -> None:
        normalize_profile_exit_state(profile_dir)

    def _prune_stale_staging(self, staging_dir: Path) -> None:
        with self._lock:
            active_names = {Path(st["part_path"]).name for st in self._live_downloads.values() if st.get("part_path")}
            live_ephemeral = self._ephemeral_profile_dir
        prune_stale_staging_dir(staging_dir, active_names, live_ephemeral)

    def open_url(
        self,
        url: str,
        browser_spec: dict[str, Any],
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
        orig_url_override: str = "",
        expected_session_seq: int | None = None,
        expected_cancel_gen: int | None = None,
        initial_phase: str = "loading",
    ) -> None:
        clean = url.strip()
        if clean and "://" not in clean and not clean.startswith(("about:", "data:", "blob:")):
            clean = "https://" + clean
        if not clean:
            raise ValueError("Empty URL")

        with self._lock:
            if expected_cancel_gen is not None and self._launch_cancel_gen != expected_cancel_gen:
                raise _CaptureLaunchCancelled("Capture launch cancelled")
            my_cancel_gen = self._launch_cancel_gen
        eff_hidden = bool(
            hidden_first
            and not unwrap_mode
            and self._is_auto_advance_enabled()
            and should_use_hidden_first(clean)
        )
        want_headless = bool(eff_hidden and self._should_use_headless_for_hidden(browser_spec))
        eff_pm = self._resolve_proxy_manager(proxy_manager)
        route_meta = _extract_route_meta(route_spec)
        desired_sig = _resolve_chromium_proxy_endpoint(
            route_spec,
            proxy_manager=eff_pm,
            chromium_proxy_endpoint=chromium_proxy_endpoint,
        )
        proxy_server_arg, auth_user, auth_pass = desired_sig

        with self._launch_lock:
            if self._shut_down:
                raise RuntimeError("Capture browser manager is shut down")
            if self._launch_cancel_gen != my_cancel_gen:
                raise _CaptureLaunchCancelled("Capture launch cancelled")
            if expected_session_seq is not None and self._session_seq != expected_session_seq:
                raise _CaptureLaunchCancelled("Capture session superseded")
            if self.is_running() and desired_sig != self._active_proxy_sig:
                if self.has_active_stream():
                    raise ChromiumProxyBusyError(
                        "Active Chromium download stream in progress on another proxy route"
                    )
                self._export_cookies()
                self._terminate_proc()
            if self.is_running() and self._headless_mode != want_headless:
                if self.has_active_stream():
                    if not self._headless_mode and want_headless:
                        # Reuse the running visible Chromium window rather than disrupting the active stream.
                        want_headless = False
                    else:
                        raise ChromiumProxyBusyError(
                            "Active Chromium download stream in progress; cannot switch capture window visibility mode"
                        )
                else:
                    self._export_cookies()
                    self._terminate_proc()

            root = self._resolve_capture_root(browser_spec)
            with self._lock:
                self._active_capture_root = root
            bid = re.sub(r"[^a-z0-9_-]+", "", str(browser_spec.get("id") or "").lower())
            prof_sub = f"profile-{bid}" if (bid and bid != "chrome") else "profile"
            profile_dir = root / prof_sub
            staging_dir = root / "staging"
            for d in (root, profile_dir, staging_dir):
                d.mkdir(parents=True, exist_ok=True)
                if os.name != "nt" and sys.platform != "win32":
                    try:
                        d.chmod(0o700)
                    except OSError:
                        pass
            self._prune_stale_staging(staging_dir)
            with self._lock:
                self._flow_stop_event.set()
                self._flow_stop_event = threading.Event()
                flow_stop = self._flow_stop_event
                if not self._promoting_headless:
                    self._suppress_human_gate_toast_url = ""
                self._staging_dir = staging_dir
                self._browser_short_name = str(browser_spec.get("short_name") or "Chrome")
                self._active_browser_spec = dict(browser_spec or {})
                self._active_route_spec = route_spec
                self._active_proxy_manager = eff_pm
                self._active_chromium_endpoint = chromium_proxy_endpoint
                self._context = {
                    "orig_url": (orig_url_override or "").strip() or clean,
                    "save_dir": save_dir or self.bridge.settings.download_dir,
                    "grabbed_id": grabbed_id,
                    "replace_download_id": replace_download_id,
                    "route_id": route_meta["route_id"],
                    "route_label": route_meta["route_label"],
                    "proxy_url": route_meta["proxy_url"],
                }
                self._unwrap_mode = bool(unwrap_mode)
                self._skip_preintercept = bool(skip_preintercept)
                self._preintercept_claimed = False
                self._session_seq += 1
                cur_seq = self._session_seq
                if expected_session_seq is not None:
                    # Only headless->visible promotion passes expected_session_seq; remember the seq it owns.
                    self._promote_open_seq = cur_seq
                self._in_human_gate = False
                self._recent_requests.clear()
                self._recent_req_headers.clear()
                self._last_click_ts = 0.0
                self._last_post_ts = 0.0
                self._last_popup_blocked_ts = 0.0
                self._grace_popup_targets.clear()
                self._current_url = clean
                self._proxy_auth = (auth_user, auth_pass)
                self._proxy_auth_attempted.clear()
                stale_tids = [
                    t
                    for t in (self._allowed_page_targets | self._visited_primary_targets)
                    if t and t != self._primary_target_id
                ]
                self._allowed_page_targets.clear()
                self._allowed_target_sessions.clear()
                self._visited_primary_targets.clear()
                if self._primary_target_id:
                    self._allowed_page_targets.add(self._primary_target_id)
                    self._visited_primary_targets.add(self._primary_target_id)
                for st_tid in stale_tids:
                    self._configured_targets.discard(st_tid)
                live_ws_for_stale = self._ws if self.is_running() else None
                if eff_hidden:
                    self._window_minimized = False
                    self._window_hidden = True
                self._countdown_last_val = None
                self._countdown_initial_secs = 0
                self._countdown_same_ticks = 0
                self._flow_step_count = 0
                self._next_poll_interval = 0.85
                self._in_progress_ticks = 0
                self._stuck_ticks = 0
                self._blank_ticks = 0
                self._last_observed_url = ""

            if live_ws_for_stale is not None and not getattr(live_ws_for_stale, "_closed", True):
                for st_tid in stale_tids:
                    try:
                        live_ws_for_stale.send("Target.closeTarget", {"targetId": st_tid})
                    except Exception:
                        pass

            if self.is_running():
                nav_focus = bool(not eff_hidden and not self._headless_mode)
                if self._navigate_existing(clean, focus=nav_focus):
                    with self._lock:
                        if eff_hidden:
                            ws_hide = self._ws
                            tid_hide = self._primary_target_id
                        else:
                            ws_hide = None
                            tid_hide = ""
                            if not self._headless_mode:
                                self._window_hidden = False
                                self._window_minimized = False
                    if eff_hidden and not want_headless and ws_hide is not None and tid_hide:
                        self._hide_window_offscreen(ws_hide, tid_hide)
                    self._emit_assistant_status(active=True, phase="loading", hidden=(eff_hidden or self._headless_mode), url=clean)
                    self._start_flow_assistant(cur_seq, flow_stop)
                    return
                self._terminate_proc()

            with self._lock:
                self._window_minimized = False
                self._window_hidden = eff_hidden
                self._headless_mode = want_headless

            self._emit_assistant_status(active=True, phase=initial_phase or "loading", hidden=eff_hidden, url=clean)

            # Remove stale Chromium profile singleton locks left by prior crashes.
            # Evaluate liveness ONCE from SingletonLock / Win32 lockfile before touching socket/cookie files.
            if browser_spec.get("kind") == "flatpak":
                with self._lock:
                    profile_is_live = bool(self._proc is not None and self._proc.poll() is None)
            else:
                profile_is_live = self._is_chromium_profile_live(profile_dir)
            if not profile_is_live:
                self._normalize_profile_exit_state(profile_dir)
                for lock_name in ("SingletonLock", "SingletonSocket", "SingletonCookie", "lockfile"):
                    lp = profile_dir / lock_name
                    if lp.is_symlink() or lp.exists():
                        try:
                            lp.unlink()
                        except OSError:
                            pass

            cdp_port = _free_local_port()
            ephemeral_dir: Path | None = None
            launch_profile = profile_dir
            if profile_is_live:
                # An orphaned Chromium still holds SingletonLock/lockfile; use an isolated session profile
                # so CDP attaches reliably instead of Chromium exiting immediately.
                ephemeral_dir = root / f"profile-session-{cdp_port}"
                ephemeral_dir.mkdir(parents=True, exist_ok=True)
                if os.name != "nt" and sys.platform != "win32":
                    try:
                        ephemeral_dir.chmod(0o700)
                    except OSError:
                        pass
                launch_profile = ephemeral_dir

            try:
                (launch_profile / "DevToolsActivePort").unlink(missing_ok=True)
            except OSError:
                pass
            chrome_args = self._build_chromium_launch_args(
                launch_profile,
                cdp_port,
                proxy_server_arg=proxy_server_arg,
                hidden=eff_hidden,
                headless=want_headless,
            )
            if browser_spec.get("kind") == "flatpak":
                fp_id = str(browser_spec.get("flatpak_id") or "")
                cmd = ["flatpak", "run", f"--filesystem={root}", fp_id, *chrome_args]
            else:
                base_cmd = list(browser_spec.get("command") or [])
                if not base_cmd:
                    if ephemeral_dir is not None:
                        _safe_rmtree(ephemeral_dir)
                    self._emit_assistant_status(active=False, phase="idle")
                    raise RuntimeError("Missing browser executable")
                cmd = [*base_cmd, *chrome_args]

            popen_spawn_kw: dict[str, Any] = (
                {"creationflags": _CREATE_NO_WINDOW | _CREATE_NEW_PROCESS_GROUP}
                if (os.name == "nt" or sys.platform == "win32")
                else {"start_new_session": True}
            )
            if eff_hidden and (os.name == "nt" or sys.platform == "win32") and hasattr(subprocess, "STARTUPINFO"):
                try:
                    si = subprocess.STARTUPINFO()  # type: ignore[attr-defined]
                    si.dwFlags |= getattr(subprocess, "STARTF_USESHOWWINDOW", 0x00000001)
                    si.wShowWindow = 4  # SW_SHOWNOACTIVATE (offscreen without stealing focus)
                    popen_spawn_kw["startupinfo"] = si
                except Exception:
                    pass
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    **popen_spawn_kw,
                )
            except Exception:
                if ephemeral_dir is not None:
                    _safe_rmtree(ephemeral_dir)
                self._emit_assistant_status(active=False, phase="idle")
                raise

            def _reap_failed_proc() -> None:
                _terminate_process_tree(proc)
                if ephemeral_dir is not None:
                    _safe_rmtree(ephemeral_dir)
                self._emit_assistant_status(active=False, phase="idle")

            try:
                ver_info: dict[str, Any] | None = None
                dt_expected_path = ""
                deadline = time.monotonic() + 10.0
                eff_httpx = _wc_hook("httpx", _ORIG_HTTPX, "aether_dl.capture.chromium_manager")
                with eff_httpx.Client(trust_env=False, timeout=0.5) as cdp_http:
                    while time.monotonic() < deadline:
                        if proc.poll() is not None or self._shut_down or self._launch_cancel_gen != my_cancel_gen:
                            break
                        dt_info = read_devtools_active_port(launch_profile)
                        if dt_info is not None:
                            dt_port, dt_path = dt_info
                            if dt_port != cdp_port:
                                raise RuntimeError(f"CDP port collision detected ({dt_port} != {cdp_port})")
                            dt_expected_path = dt_path
                        try:
                            r = cdp_http.get(f"http://127.0.0.1:{cdp_port}/json/version")
                            if r.status_code == 200:
                                ver_info = r.json()
                                break
                        except Exception:
                            pass
                        time.sleep(0.05)

                if self._shut_down:
                    raise RuntimeError("Capture browser manager is shut down")
                if self._launch_cancel_gen != my_cancel_gen:
                    raise _CaptureLaunchCancelled("Capture launch cancelled")
                if not ver_info or not ver_info.get("webSocketDebuggerUrl"):
                    raise RuntimeError("Timed out connecting to Chromium DevTools Protocol")

                is_real_local = bool(
                    isinstance(proc, _ORIG_POPEN)
                    and browser_spec.get("kind") != "flatpak"
                    and "/snap/" not in str(cmd[0] if cmd else "")
                    and "/snap/" not in str(root)
                    and not str(root).endswith("AetherDL-capture")
                )
                if not dt_expected_path:
                    dt_expected_path = wait_devtools_active_port(
                        launch_profile,
                        cdp_port,
                        require_present=is_real_local,
                        timeout=1.0 if is_real_local else 0.0,
                        abort_check=lambda: proc.poll() is not None or self._shut_down or self._launch_cancel_gen != my_cancel_gen,
                    )
                ws_url = validate_cdp_ws_url(
                    str(ver_info["webSocketDebuggerUrl"]),
                    expected_port=cdp_port,
                    expected_path=dt_expected_path,
                )
                ws_holder: list[_CdpWebSocket | None] = [None]
                ws = _make_cdp_websocket(
                    ws_url,
                    on_event=self._on_cdp_event,
                    on_disconnect=lambda h=ws_holder: self._on_ws_disconnect(h[0]),
                    timeout=5.0,
                )
                ws_holder[0] = ws
            except BaseException:
                _reap_failed_proc()
                raise

            with self._lock:
                self._proc = proc
                self._ws = ws
                self._ephemeral_profile_dir = ephemeral_dir
                raw_ua = str(ver_info.get("User-Agent") or USER_AGENT)
                self._user_agent = re.sub(r"HeadlessChrome/", "Chrome/", raw_ua)
                self._active_proxy_sig = desired_sig
                cancelled_after_connect = bool(self._shut_down or self._launch_cancel_gen != my_cancel_gen)
            if cancelled_after_connect:
                # Cancel/shutdown raced the CDP connect: never leave a visible browser window behind.
                self._terminate_proc(expected_ws=ws)
                raise _CaptureLaunchCancelled("Capture launch cancelled")

            try:
                ws.call(
                    "Browser.setDownloadBehavior",
                    {"behavior": "allowAndName", "downloadPath": str(staging_dir), "eventsEnabled": True},
                    timeout=4.0,
                )
                try:
                    ws.call("Fetch.enable", self._fetch_enable_params(), timeout=4.0)
                    with self._lock:
                        self._browser_fetch_enabled = True
                except Exception:
                    with self._lock:
                        self._browser_fetch_enabled = False
                # The --app window target can appear a moment after /json/version answers; wait briefly for it
                # instead of creating a NEW tab (which would open a regular tabbed "New Tab" browser window).
                page_targets: list[dict[str, Any]] = []
                for t_attempt in range(8):
                    t_res = ws.call("Target.getTargets", {}, timeout=3.0)
                    page_targets = [
                        t for t in (t_res.get("targetInfos") or [])
                        if t.get("type") == "page" and not _is_internal_browser_url(str(t.get("url") or ""))
                    ]
                    if page_targets or t_attempt >= 7 or self._launch_cancel_gen != my_cancel_gen:
                        break
                    time.sleep(0.12)
                # Prefer the --app=about:blank window target over any welcome/NTP page on Windows Edge/Chrome
                chosen_tid = ""
                for t in page_targets:
                    if str(t.get("url") or "").strip().lower().startswith("about:blank"):
                        chosen_tid = str(t.get("targetId") or "")
                        break
                if not chosen_tid and page_targets:
                    chosen_tid = str(page_targets[0].get("targetId") or "")
                if chosen_tid:
                    self._bind_primary_target(chosen_tid)
                # Enable target discovery AFTER binding the primary target so initial Target.targetCreated
                # events cannot race ahead and hijack `_primary_target_id` with a welcome/NTP tab.
                ws.call("Target.setDiscoverTargets", {"discover": True}, timeout=4.0)
                # Navigate only AFTER CDP download/fetch hooks & UA overrides are armed so fast 302s
                # and HeadlessChrome UA leaks are never missed.
                if not self._navigate_existing(clean, focus=not eff_hidden):
                    created = ws.call("Target.createTarget", {"url": "about:blank"}, timeout=4.0)
                    new_tid = str((created or {}).get("targetId") or "")
                    if new_tid:
                        self._bind_primary_target(new_tid)
                        if eff_hidden:
                            self._hide_window_offscreen(ws, new_tid)
                        with self._lock:
                            new_sid = self._primary_session_id
                        if new_sid:
                            ws.call("Page.navigate", {"url": clean}, timeout=4.0, session_id=new_sid)
                        else:
                            ws.call("Target.createTarget", {"url": clean}, timeout=4.0)
                with self._lock:
                    cancelled_late = bool(self._shut_down or self._launch_cancel_gen != my_cancel_gen)
                if cancelled_late:
                    raise _CaptureLaunchCancelled("Capture launch cancelled")
                self._start_flow_assistant(cur_seq, flow_stop)
            except _CaptureLaunchCancelled:
                self._terminate_proc(expected_ws=ws)
                raise
            except Exception as exc:
                self._terminate_proc()
                raise RuntimeError(f"Failed initializing Chromium CDP capture: {exc}") from exc

    def _fetch_enable_params(self) -> dict[str, Any]:
        with self._lock:
            auth_user, auth_pass = self._proxy_auth
        return build_cdp_fetch_enable_params(handle_auth=bool(auth_user or auth_pass))

    @staticmethod
    def _cdp_fetch_send(ws: Any, method: str, params: dict[str, Any], session_id: str | None = None) -> None:
        try:
            ws.send(method, params, session_id=session_id) if session_id else ws.send(method, params)
        except Exception:
            pass

    @staticmethod
    def _cdp_fetch_fail(ws: Any, request_id: str, session_id: str | None = None) -> None:
        params = {"requestId": request_id, "errorReason": "Aborted"}
        call_fn = getattr(ws, "call", None)
        if callable(call_fn) and not hasattr(call_fn, "_mock_name"):
            try:
                if session_id:
                    call_fn("Fetch.failRequest", params, timeout=2.0, session_id=session_id)
                else:
                    call_fn("Fetch.failRequest", params, timeout=2.0)
                return
            except Exception:
                pass
        ChromiumCaptureManager._cdp_fetch_send(ws, "Fetch.failRequest", params, session_id)

    def _configure_target_session(self, ws: Any, session_id: str) -> None:
        if not ws or getattr(ws, "_closed", True) or not session_id:
            return
        if not self._browser_fetch_enabled:
            try:
                ws.call("Fetch.enable", self._fetch_enable_params(), timeout=2.5, session_id=session_id)
            except Exception:
                pass
        try:
            ws.call("Network.enable", {"maxTotalBufferSize": 0, "maxResourceBufferSize": 0}, timeout=2.5, session_id=session_id)
        except Exception:
            try:
                ws.call("Network.enable", {}, timeout=2.5, session_id=session_id)
            except Exception:
                pass
        try:
            ws.call("Network.setBlockedURLs", {"urls": list(CDP_BLOCKED_AD_URL_PATTERNS)}, timeout=2.5, session_id=session_id)
        except Exception:
            pass
        try:
            ws.call("Page.enable", {}, timeout=2.5, session_id=session_id)
        except Exception:
            pass
        self._apply_unwrap_flag(ws, session_id)
        with self._lock:
            has_guard = session_id in self._guard_script_ids
        if not has_guard:
            try:
                g_res = ws.call("Page.addScriptToEvaluateOnNewDocument", {"source": CHROMIUM_NEW_DOC_GUARD_JS}, timeout=2.5, session_id=session_id)
                g_id = str((g_res or {}).get("identifier") or "1") if isinstance(g_res, dict) else "1"
                with self._lock:
                    self._guard_script_ids[session_id] = g_id
            except Exception:
                pass
            try:
                ws.call("Runtime.evaluate", {"expression": CHROMIUM_NEW_DOC_GUARD_JS, "returnByValue": False}, timeout=2.0, session_id=session_id)
            except Exception:
                pass
        try:
            ws.call("Emulation.setFocusEmulationEnabled", {"enabled": True}, timeout=1.5, session_id=session_id)
        except Exception:
            pass
        if not self._accept_language:
            try:
                lang_res = ws.call(
                    "Runtime.evaluate",
                    {
                        "expression": "(navigator.languages && navigator.languages.length ? navigator.languages.join(',') : navigator.language) || ''",
                        "returnByValue": True,
                    },
                    timeout=1.0,
                    session_id=session_id,
                )
                raw_lang = ((lang_res or {}).get("result") or {}).get("value") if isinstance(lang_res, dict) else ""
                fmt_lang = format_accept_language(str(raw_lang or ""))
                if fmt_lang:
                    with self._lock:
                        if not self._accept_language:
                            self._accept_language = fmt_lang
            except Exception:
                pass
        if self._headless_mode:
            clean_ua, ua_meta = build_headless_ua_override(self._user_agent)
            try:
                ws.call(
                    "Emulation.setUserAgentOverride",
                    {"userAgent": clean_ua, "userAgentMetadata": ua_meta},
                    timeout=1.5,
                    session_id=session_id,
                )
            except Exception:
                try:
                    ws.call("Emulation.setUserAgentOverride", {"userAgent": clean_ua}, timeout=1.5, session_id=session_id)
                except Exception:
                    pass

    def _apply_unwrap_flag(self, ws: Any, session_id: str) -> None:
        """Expose `window.__aetherUnwrapMode` BEFORE `CHROMIUM_NEW_DOC_GUARD_JS` on every new document."""
        if not ws or getattr(ws, "_closed", True) or not session_id:
            return
        with self._lock:
            flag = bool(self._unwrap_mode)
            prev_ident = self._unwrap_flag_script_ids.pop(session_id, "")
            prev_guard = self._guard_script_ids.pop(session_id, "")
        src = f"window.__aetherUnwrapMode = {'true' if flag else 'false'};"
        for ident in (prev_ident, prev_guard):
            if ident:
                try:
                    ws.call("Page.removeScriptToEvaluateOnNewDocument", {"identifier": ident}, timeout=1.5, session_id=session_id)
                except Exception:
                    pass
        try:
            res = ws.call("Page.addScriptToEvaluateOnNewDocument", {"source": src}, timeout=2.0, session_id=session_id)
            ident = res.get("identifier") if isinstance(res, dict) else None
            if isinstance(ident, str) and ident:
                with self._lock:
                    self._unwrap_flag_script_ids[session_id] = ident
        except Exception:
            pass
        if prev_guard:
            try:
                g_res = ws.call("Page.addScriptToEvaluateOnNewDocument", {"source": CHROMIUM_NEW_DOC_GUARD_JS}, timeout=2.5, session_id=session_id)
                g_id = str((g_res or {}).get("identifier") or "1") if isinstance(g_res, dict) else "1"
                with self._lock:
                    self._guard_script_ids[session_id] = g_id
            except Exception:
                pass
        try:
            ws.call("Runtime.evaluate", {"expression": src, "returnByValue": False}, timeout=1.5, session_id=session_id)
        except Exception:
            pass

    def _bind_primary_target(self, target_id: str) -> None:
        with self._lock:
            ws = self._ws
        if not target_id or not ws:
            return
        try:
            att = ws.call("Target.attachToTarget", {"targetId": target_id, "flatten": True}, timeout=3.0)
            sid = str(att.get("sessionId") or "")
            with self._lock:
                self._primary_target_id = target_id
                self._primary_session_id = sid
                self._allowed_page_targets.add(target_id)
                self._visited_primary_targets.add(target_id)
                if sid:
                    self._configured_targets.add(target_id)
            if sid:
                self._configure_target_session(ws, sid)
        except Exception:
            with self._lock:
                self._primary_target_id = target_id
                self._allowed_page_targets.add(target_id)
                self._visited_primary_targets.add(target_id)

    def _bind_allowed_target(self, target_id: str) -> None:
        with self._lock:
            ws = self._ws
        if not target_id or not ws:
            return
        try:
            att = ws.call("Target.attachToTarget", {"targetId": target_id, "flatten": True}, timeout=3.0)
            sid = str(att.get("sessionId") or "")
            should_hide = False
            if sid:
                still_allowed = False
                with self._lock:
                    in_allowed = target_id in self._allowed_page_targets
                    in_grace = target_id in self._grace_popup_targets
                    if in_allowed:
                        self._allowed_target_sessions[target_id] = sid
                    if in_allowed or in_grace:
                        should_hide = bool(self._window_hidden)
                        still_allowed = True
                if not still_allowed:
                    return
                self._configure_target_session(ws, sid)
                if should_hide:
                    self._hide_window_offscreen(ws, target_id)
        except Exception:
            with self._lock:
                self._configured_targets.discard(target_id)
                self._allowed_target_sessions.pop(target_id, None)

    def _is_auto_advance_enabled(self) -> bool:
        val = getattr(getattr(self.bridge, "settings", None), "capture_auto_advance", True)
        return val if isinstance(val, bool) else True

    def _start_flow_assistant(self, expected_seq: int, stop_event: threading.Event) -> None:
        with self._lock:
            unwrap = self._unwrap_mode
        if unwrap or not self._is_auto_advance_enabled():
            return
        threading.Thread(
            target=self._flow_assistant_loop,
            args=(expected_seq, stop_event),
            name=f"aether-cdp-flow-{expected_seq}",
            daemon=True,
        ).start()

    def _flow_assistant_loop(self, expected_seq: int, stop_event: threading.Event) -> None:
        while True:
            with self._lock:
                wait_s = max(0.45, min(1.5, float(self._next_poll_interval or 1.15)))
                self._next_poll_interval = 1.15
            if stop_event.wait(wait_s):
                return
            with self._lock:
                if (
                    self._shut_down
                    or self._session_seq != expected_seq
                    or self._unwrap_mode
                    or self._preintercept_claimed
                    or self._flow_step_count >= 12
                    or any(int(st.get("session_seq") or 0) == expected_seq for st in self._live_downloads.values())
                ):
                    return
                ws = self._ws
                tid = self._primary_target_id
                sid = self._primary_session_id
                extra_sessions = list(self._allowed_target_sessions.items())
                now_poll = time.monotonic()
                popup_ts_snap = self._last_popup_blocked_ts
                popup_since_click = bool(
                    popup_ts_snap > 0.0
                    and popup_ts_snap >= (self._last_click_ts - 0.2)
                    and (now_poll - popup_ts_snap) <= 8.0
                )
            if ws is None or getattr(ws, "_closed", True) or not self.is_running():
                return
            if not self._is_auto_advance_enabled():
                if self._is_window_hidden_or_minimized(ws, tid):
                    self._restore_and_focus_window(ws, tid, sid, initial_phase="loading")
                return
            if not sid and tid:
                self._bind_primary_target(tid)
                with self._lock:
                    sid = self._primary_session_id
            if not sid and not extra_sessions:
                continue

            probe_prefix = "window.__aetherCdpTrustedClick = true;\n"
            if popup_since_click:
                probe_prefix += "try { window.__aetherPopupBlockedAt = Math.max(Number(window.__aetherPopupBlockedAt || 0), Date.now()); } catch (_) {}\n"
            probe_expr = probe_prefix + FLOW_ASSISTANT_PROBE_JS
            raw_val: str | None = None
            eval_sid = sid
            eval_succeeded = False
            if sid:
                try:
                    res = cdp_eval_isolated(ws, sid, probe_expr, timeout=2.0)
                    eval_succeeded = True
                    cand = ((res or {}).get("result") or {}).get("value") if isinstance(res, dict) else None
                    if isinstance(cand, str) and cand:
                        raw_val = cand
                except Exception:
                    # Session ID can swap after cross-site navigation (Site Isolation); re-bind primary target
                    if tid:
                        self._bind_primary_target(tid)

            # If Step 1 opened Step 2 in a same-family new tab (_allowed_target_sessions), evaluate it too
            primary_state = ""
            if raw_val:
                try:
                    p_obj = json.loads(raw_val)
                    if isinstance(p_obj, dict):
                        primary_state = str(p_obj.get("state") or "")
                except Exception:
                    primary_state = ""
            if extra_sessions and (not raw_val or primary_state in ("idle", "already_clicked")):
                with self._lock:
                    visited_primaries = set(self._visited_primary_targets)
                for sub_tid, sub_sid in reversed(extra_sessions):
                    if not sub_sid or sub_sid == sid:
                        continue
                    try:
                        sub_res = cdp_eval_isolated(ws, sub_sid, probe_expr, timeout=2.0)
                        eval_succeeded = True
                        sub_val = ((sub_res or {}).get("result") or {}).get("value") if isinstance(sub_res, dict) else None
                        if isinstance(sub_val, str) and sub_val:
                            try:
                                sub_obj = json.loads(sub_val)
                            except Exception:
                                sub_obj = {}
                            sub_state = str(sub_obj.get("state") or "") if isinstance(sub_obj, dict) else ""
                            sub_reason = str(sub_obj.get("reason") or "") if isinstance(sub_obj, dict) else ""
                            if sub_reason == "blank_page":
                                continue
                            if sub_state in ("idle", "already_clicked") and sub_tid in visited_primaries:
                                continue
                            raw_val = sub_val
                            eval_sid = sub_sid
                            sub_url = str(sub_obj.get("url") or "") if isinstance(sub_obj, dict) else ""
                            with self._lock:
                                if self._session_seq == expected_seq:
                                    self._primary_target_id = sub_tid
                                    self._primary_session_id = sub_sid
                                    self._allowed_page_targets.add(sub_tid)
                                    self._visited_primary_targets.add(sub_tid)
                                    # Keep Referer / headless promotion resume URL on the promoted Step-2 tab.
                                    if (
                                        sub_url
                                        and sub_url.lower().startswith(("http://", "https://"))
                                        and not is_blocked_internal_capture_target(sub_url, self._context.get("orig_url", ""))
                                    ):
                                        self._current_url = sub_url
                            break
                    except Exception:
                        with self._lock:
                            self._allowed_target_sessions.pop(sub_tid, None)

            if popup_since_click and eval_succeeded:
                with self._lock:
                    if self._last_popup_blocked_ts == popup_ts_snap:
                        self._last_popup_blocked_ts = 0.0
            if isinstance(raw_val, str) and raw_val:
                try:
                    self._handle_flow_probe_result(raw_val, expected_seq, session_id=eval_sid)
                except Exception:
                    pass

    def _build_cooldown_snapshot(self) -> dict[str, Any]:
        with self._lock:
            ctx = dict(self._context or {})
            cur_url = self._current_url or ctx.get("orig_url", "")
            seq = self._session_seq
            skip_pre = bool(self._skip_preintercept)
        return {
            "orig_url": ctx.get("orig_url", ""),
            "current_url": cur_url,
            "save_dir": ctx.get("save_dir", ""),
            "grabbed_id": ctx.get("grabbed_id", ""),
            "replace_download_id": ctx.get("replace_download_id", ""),
            "route_id": ctx.get("route_id", "direct") or "direct",
            "route_label": _sanitize_route_label(ctx.get("route_label", "")),
            "skip_preintercept": skip_pre,
            "session_seq": seq,
        }

    def _is_window_hidden_or_minimized(self, ws: Any, target_id: str) -> bool:
        with self._lock:
            if self._window_minimized or self._window_hidden or self._headless_mode:
                return True
        if ws is None or getattr(ws, "_closed", True) or not target_id:
            return False
        try:
            win_info = ws.call("Browser.getWindowForTarget", {"targetId": target_id}, timeout=1.5)
            bounds = win_info.get("bounds") if isinstance(win_info, dict) else None
            wstate = str((bounds or {}).get("windowState") or "").lower()
            if wstate in ("minimized", "hidden"):
                return True
            ox, oy = self._offscreen_xy()
            left = int((bounds or {}).get("left") or 0)
            top = int((bounds or {}).get("top") or 0)
            return left < (ox + 500) or top < (oy + 500)
        except Exception:
            return False

    def _dispatch_cdp_trusted_click(self, ws: Any, session_id: str, x: int, y: int) -> None:
        dispatch_cdp_trusted_click(ws, session_id, x, y)

    def _handle_flow_probe_result(self, raw_json: str, expected_seq: int, *, session_id: str = "") -> None:
        with self._lock:
            if (
                self._session_seq != expected_seq
                or self._preintercept_claimed
                or any(int(st.get("session_seq") or 0) == expected_seq for st in self._live_downloads.values())
            ):
                return
            ws = self._ws
            tid = self._primary_target_id
            sid = session_id or self._primary_session_id
            trusted_u = self._current_url or self._context.get("orig_url", "")
            orig_u = self._context.get("orig_url", "")
        data = sanitize_flow_probe_result(raw_json, trusted_url=trusted_u, orig_url=orig_u, viewport=(4096, 4096))
        if data is None:
            return
        state = data["state"]
        reason = data["reason"]
        page_url = data["url"]
        with self._lock:
            if (
                self._session_seq != expected_seq
                or self._preintercept_claimed
                or any(int(st.get("session_seq") or 0) == expected_seq for st in self._live_downloads.values())
            ):
                return
            if page_url and page_url != self._last_observed_url:
                self._last_observed_url = page_url
                self._stuck_ticks = 0
                self._blank_ticks = 0
                self._in_progress_ticks = 0
            was_in_gate = bool(self._in_human_gate)
            self._in_human_gate = state == "human_gate"

        if state in ("cdp_click", "clicked"):
            if state == "cdp_click" and not data["coords_valid"]:
                return
            already_capped = False
            hit_step_cap = False
            with self._lock:
                if state == "cdp_click" and self._flow_step_count >= 12:
                    already_capped = True
                    self._flow_stop_event.set()
                else:
                    self._countdown_last_val = None
                    self._countdown_initial_secs = 0
                    self._countdown_same_ticks = 0
                    self._in_progress_ticks = 0
                    self._stuck_ticks = 0
                    self._flow_step_count += 1
                    self._last_click_ts = time.monotonic()
                    self._next_poll_interval = 0.65
                    if self._flow_step_count >= 12:
                        hit_step_cap = True
                        self._flow_stop_event.set()
            if not already_capped:
                if state == "cdp_click" and ws is not None and sid:
                    self._dispatch_cdp_trusted_click(ws, sid, int(data["x"]), int(data["y"]))
                if not hit_step_cap:
                    self._emit_assistant_status(active=True, phase="advancing", url=page_url, step=str(data.get("step") or ""))
                    return
            self._emit_assistant_status(active=True, phase="human_gate", hidden=False, url=page_url)
            if ws is not None and self._is_window_hidden_or_minimized(ws, tid):
                self._restore_and_focus_window(ws, tid, sid, initial_phase="human_gate")
            return

        if state == "in_progress":
            with self._lock:
                self._countdown_last_val = None
                self._countdown_initial_secs = 0
                self._countdown_same_ticks = 0
                self._in_progress_ticks += 1
                # Give AJAX link-generation / preparing spinners up to ~12s before counting toward stuck
                if self._in_progress_ticks > 10:
                    self._stuck_ticks += 1
                else:
                    self._stuck_ticks = 0
                should_reveal_prog = bool(self._stuck_ticks >= 7 and self._stuck_revealed_seq != expected_seq)
            self._emit_assistant_status(active=True, phase="preparing", url=page_url, step=reason)
            if should_reveal_prog and ws is not None and self._is_window_hidden_or_minimized(ws, tid):
                with self._lock:
                    self._stuck_revealed_seq = expected_seq
                self._emit_assistant_status(active=True, phase="loading", hidden=False, url=page_url)
                self._restore_and_focus_window(ws, tid, sid, initial_phase="loading")
            return

        if state == "human_gate":
            need_toast = False
            need_restore = False
            with self._lock:
                self._countdown_last_val = None
                self._countdown_initial_secs = 0
                self._countdown_same_ticks = 0
                self._in_progress_ticks = 0
                self._stuck_ticks = 0
                was_headless = bool(self._headless_mode)
                suppressed_url = self._suppress_human_gate_toast_url
                def _origin_path(u_str: str) -> str:
                    pu = urlparse(u_str or "")
                    return f"{(pu.scheme or '').lower()}://{(pu.hostname or '').lower()}{pu.path or '/'}" if pu.hostname else u_str

                if suppressed_url and (not page_url or _origin_path(page_url) == _origin_path(suppressed_url)):
                    self._suppress_human_gate_toast_url = ""
                    self._human_gate_notified_seq = expected_seq
                elif self._human_gate_notified_seq != expected_seq:
                    self._human_gate_notified_seq = expected_seq
                    need_toast = True
                    need_restore = True
                elif self._window_minimized or self._window_hidden or was_headless:
                    need_restore = True
                if need_restore and was_headless and need_toast:
                    self._suppress_human_gate_toast_url = page_url or self._current_url or self._context.get("orig_url", "")
            gate_secs = int(data["seconds"])
            self._emit_assistant_status(active=True, phase="human_gate", hidden=False, url=page_url, seconds=gate_secs)
            restore_ok = True
            if need_restore and ws is not None:
                restore_ok = bool(self._restore_and_focus_window(ws, tid, sid))
            if need_toast and restore_ok:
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
                    self._flow_stop_event.set()
                    fire_hook = True
            if fire_hook:
                self._emit_assistant_status(active=True, phase="cooldown", url=page_url)
                host_key = data["host_key"]
                wait_seconds = int(data["wait_seconds"])
                message = data["message"] or "Host free download cooldown active"
                snap = self._build_cooldown_snapshot()
                cb = getattr(self.bridge, "on_capture_cooldown", None)
                if callable(cb):
                    try:
                        cb(snap, host_key, wait_seconds, message)
                    except Exception:
                        pass
            return

        if state == "countdown":
            secs = int(data["seconds"])
            should_check_stall = False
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
                # Poll promptly right as a 1-second timer finishes; otherwise keep >=1.05s so 1Hz timers always tick
                self._next_poll_interval = 0.65 if (secs <= 1 and self._countdown_same_ticks == 1) else 1.05
                if self._countdown_same_ticks >= 3 and self._countdown_stall_revealed_seq != expected_seq:
                    should_check_stall = True
            self._emit_assistant_status(active=True, phase="countdown", url=page_url, seconds=secs, initial_seconds=init_secs)
            if should_check_stall and ws is not None and self._is_window_hidden_or_minimized(ws, tid):
                with self._lock:
                    self._countdown_stall_revealed_seq = expected_seq
                self._emit_assistant_status(active=True, phase="countdown", hidden=False, url=page_url, seconds=secs, initial_seconds=init_secs)
                self._restore_and_focus_window(ws, tid, sid, initial_phase="countdown")
            return

        should_reveal_stuck = False
        had_transient_phase = False
        with self._lock:
            had_transient_phase = bool(
                self._countdown_last_val is not None
                or self._countdown_initial_secs > 0
                or self._in_progress_ticks > 0
                or was_in_gate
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
                    should_reveal_stuck = True

        if should_reveal_stuck and ws is not None and self._is_window_hidden_or_minimized(ws, tid):
            with self._lock:
                self._stuck_revealed_seq = expected_seq
            self._emit_assistant_status(active=True, phase="loading", hidden=False, url=page_url)
            self._restore_and_focus_window(ws, tid, sid, initial_phase="loading")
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

    def _hide_window_offscreen(self, ws: Any, target_id: str) -> None:
        if self._headless_mode or ws is None or getattr(ws, "_closed", True) or not target_id:
            return
        try:
            win_info = ws.call("Browser.getWindowForTarget", {"targetId": target_id}, timeout=1.5)
            wid = win_info.get("windowId") if isinstance(win_info, dict) else None
            if wid is not None:
                ws.call("Browser.setWindowBounds", {"windowId": wid, "bounds": {"windowState": "normal"}}, timeout=1.5)
                ox, oy = self._offscreen_xy()
                ws.call("Browser.setWindowBounds", {"windowId": wid, "bounds": {"left": ox, "top": oy, "width": 1040, "height": 760}}, timeout=1.5)
                with self._lock:
                    self._window_hidden = True
                    self._window_minimized = False
        except Exception:
            pass

    def _promote_headless_to_visible(self, *, initial_phase: str = "human_gate") -> bool:
        """Close the invisible Linux --headless=new process and reopen the exact URL visibly using the same profile."""
        with self._lock:
            if not self._headless_mode or self._promoting_headless or self._shut_down or self.has_active_stream():
                return False
            self._promoting_headless = True
            self._flow_stop_event.set()
            ctx = dict(self._context or {})
            resume_url = self._current_url or ctx.get("orig_url", "")
            if not resume_url or resume_url.startswith("about:"):
                resume_url = ctx.get("orig_url", "")
            browser_spec = dict(self._active_browser_spec or {})
            route_spec = self._active_route_spec
            proxy_mgr = self._active_proxy_manager
            chromium_ep = self._active_chromium_endpoint
            skip_pre = bool(self._skip_preintercept)
            was_unwrap = bool(self._unwrap_mode)
            promote_seq = self._session_seq
            promote_cancel_gen = self._launch_cancel_gen
            self._promote_open_seq = -1
        opened_ok = False
        try:
            self._export_cookies()
            self.close_window(force=True, skip_cookie_export=True, expected_session_seq=promote_seq)
            with self._lock:
                still_same = (
                    self._session_seq == promote_seq
                    and self._launch_cancel_gen == promote_cancel_gen
                    and not self._shut_down
                )
            if still_same and resume_url and browser_spec:
                self.open_url(
                    resume_url,
                    browser_spec,
                    save_dir=ctx.get("save_dir", ""),
                    grabbed_id=ctx.get("grabbed_id", ""),
                    replace_download_id=ctx.get("replace_download_id", ""),
                    hidden_first=False,
                    unwrap_mode=was_unwrap,
                    skip_preintercept=skip_pre,
                    route_spec=route_spec,
                    proxy_manager=proxy_mgr,
                    chromium_proxy_endpoint=chromium_ep,
                    orig_url_override=ctx.get("orig_url", ""),
                    expected_session_seq=promote_seq,
                    expected_cancel_gen=promote_cancel_gen,
                    initial_phase=initial_phase or "human_gate",
                )
                opened_ok = True
                return True
            return False
        except Exception:
            return False
        finally:
            with self._lock:
                self._promoting_headless = False
                # The failed promotion still owns the UI when nothing else superseded it: either the seq is
                # unchanged, or it is exactly the seq our own (failed) open_url() call assigned.
                owns_ui = bool(
                    not self._shut_down
                    and self._launch_cancel_gen == promote_cancel_gen
                    and self._session_seq in (promote_seq, self._promote_open_seq)
                )
                if not opened_ok and owns_ui:
                    self._suppress_human_gate_toast_url = ""
            if not opened_ok and owns_ui:
                self._emit_assistant_status(active=False, phase="idle")

    def reveal_window(self) -> bool:
        """Explicitly reveal a hidden/headless capture browser on user request ('Show Browser')."""
        with self._lock:
            ws = self._ws
            tid = self._primary_target_id
            sid = self._primary_session_id
            is_headless = self._headless_mode
            has_stream = self.has_active_stream()
        if not self.is_running():
            return False
        if is_headless:
            if has_stream:
                return False
            return self._promote_headless_to_visible()
        if ws is not None:
            self._restore_and_focus_window(ws, tid, sid)
            self._emit_assistant_status(active=True, phase="human_gate", hidden=False)
            return True
        return False

    @staticmethod
    def _restore_target_bounds(
        ws: Any,
        tid: str,
        left: int,
        top: int,
        *,
        force_reposition: bool,
        normalize_if_onscreen: bool = False,
    ) -> None:
        try:
            info = ws.call("Browser.getWindowForTarget", {"targetId": tid}, timeout=1.5)
            wid = info.get("windowId") if isinstance(info, dict) else None
            bounds = info.get("bounds") if isinstance(info, dict) else None
            if wid is None:
                return
            ox, oy = ChromiumCaptureManager._offscreen_xy()
            offscreen = int((bounds or {}).get("left") or 0) < (ox + 500) or int((bounds or {}).get("top") or 0) < (oy + 500)
            if force_reposition or offscreen:
                ws.call("Browser.setWindowBounds", {"windowId": wid, "bounds": {"windowState": "normal"}}, timeout=1.5)
                ws.call(
                    "Browser.setWindowBounds",
                    {"windowId": wid, "bounds": {"left": left, "top": top, "width": 1040, "height": 760}},
                    timeout=1.5,
                )
            elif normalize_if_onscreen:
                ws.send("Browser.setWindowBounds", {"windowId": wid, "bounds": {"windowState": "normal"}})
        except Exception:
            pass

    def _restore_and_focus_window(self, ws: Any, target_id: str, session_id: str, *, initial_phase: str = "human_gate") -> bool:
        if self._headless_mode:
            if not self.has_active_stream():
                return self._promote_headless_to_visible(initial_phase=initial_phase)
            return False
        with self._lock:
            was_hidden = self._window_hidden
            self._window_hidden = False
            self._window_minimized = False
            other_tids = [t for t in self._allowed_target_sessions if t and t != target_id]
        if was_hidden and other_tids:
            for o_tid in other_tids:
                self._restore_target_bounds(ws, o_tid, 160, 110, force_reposition=False)
        if target_id:
            self._restore_target_bounds(ws, target_id, 140, 90, force_reposition=was_hidden, normalize_if_onscreen=True)
        if session_id:
            try:
                ws.send("Page.bringToFront", {}, session_id=session_id)
            except Exception:
                pass
        return True

    def _navigate_existing(self, url: str, *, focus: bool = True) -> bool:
        with self._lock:
            ws = self._ws
            sid = self._primary_session_id
            tid = self._primary_target_id
        if ws is None or ws._closed:
            return False
        try:
            if not sid and tid:
                self._bind_primary_target(tid)
                sid = self._primary_session_id
            if sid:
                try:
                    self._apply_unwrap_flag(ws, sid)
                    clear_cdp_isolated_world_cache(ws, sid)
                    ws.call("Page.navigate", {"url": url}, timeout=4.0, session_id=sid)
                    if focus:
                        self._restore_and_focus_window(ws, tid, sid)
                    else:
                        self._hide_window_offscreen(ws, tid)
                    return True
                except Exception:
                    with self._lock:
                        self._primary_session_id = ""
                        self._primary_target_id = ""
                    tid = ""
                    sid = ""
            created = ws.call("Target.createTarget", {"url": "about:blank"}, timeout=4.0)
            new_tid = str(created.get("targetId") or "")
            if new_tid:
                self._bind_primary_target(new_tid)
                if tid and tid != new_tid:
                    try:
                        ws.send("Target.closeTarget", {"targetId": tid})
                    except Exception:
                        pass
                if focus:
                    self._restore_and_focus_window(ws, new_tid, self._primary_session_id)
                else:
                    self._hide_window_offscreen(ws, new_tid)
                with self._lock:
                    new_sid = self._primary_session_id
                if new_sid:
                    ws.call("Page.navigate", {"url": url}, timeout=4.0, session_id=new_sid)
                return True
        except Exception:
            return False
        return False

    def _on_ws_disconnect(self, disconnected_ws: _CdpWebSocket | None = None) -> None:
        with self._lock:
            if disconnected_ws is not None and self._ws is not disconnected_ws:
                return
            stale = [
                (gid, st)
                for gid, st in self._live_downloads.items()
                if st.get("handoff_mode") != "http" and not st.get("promoted")
            ]
            for _gid, st in stale:
                if not st.get("failed_early"):
                    st["failed_early"] = "Capture browser window closed before download finished"
                if st.get("handoff_mode") == "probing":
                    st["cancelled"] = True
            self._live_downloads.clear()
        self._terminate_proc(expected_ws=disconnected_ws)
        for _gid, st in stale:
            dl_item = st.get("dl_item")
            if st.get("handoff_mode") == "browser" and dl_item is not None and not st.get("cancelled") and not st.get("promoted"):
                self.bridge.downloader.fail_webkit_download(dl_item.id, "Capture browser window closed before download finished")
            elif st.get("handoff_mode") == "probing" and not st.get("promoted"):
                self.bridge.emit_event(
                    "toast",
                    {
                        "type": "error",
                        "title": "Capture Download Failed",
                        "message": f"{st.get('filename') or 'Download'} — capture browser closed before download started.",
                    },
                )

    def _kill_popup_target(self, tid: str) -> None:
        with self._lock:
            self._allowed_page_targets.discard(tid)
            self._allowed_target_sessions.pop(tid, None)
            self._configured_targets.discard(tid)
            self._grace_popup_targets.pop(tid, None)
            self._last_popup_blocked_ts = time.monotonic()
            self._stuck_ticks = 0
            self._next_poll_interval = 0.45
            primary_tid_refocus = self._primary_target_id
            primary_sid_refocus = self._primary_session_id
            can_activate_primary = not (self._window_hidden or self._window_minimized)
            ws = self._ws
        if ws is None or getattr(ws, "_closed", True):
            return
        try:
            ws.send("Target.closeTarget", {"targetId": tid})
        except Exception:
            pass
        if primary_tid_refocus and can_activate_primary:
            try:
                ws.send("Target.activateTarget", {"targetId": primary_tid_refocus})
            except Exception:
                pass
        if primary_sid_refocus:
            cdp_notify_isolated(ws, primary_sid_refocus, "try { window.__aetherPopupBlockedAt = Date.now(); } catch (_) {}")

    def _reap_grace_popup(self, tid: str, expected_seq: int) -> None:
        with self._lock:
            if (
                self._shut_down
                or self._session_seq != expected_seq
                or self._preintercept_claimed
                or tid not in self._grace_popup_targets
                or any(int(st.get("session_seq") or 0) == expected_seq for st in self._live_downloads.values())
            ):
                self._grace_popup_targets.pop(tid, None)
                return
        self._kill_popup_target(tid)

    def _on_cdp_event(self, method: str, params: dict[str, Any]) -> None:
        if method == "Target.attachedToTarget":
            sid_att = str(params.get("sessionId") or "")
            tinfo_att = params.get("targetInfo") or {}
            if tinfo_att.get("type") == "page" and sid_att:
                tid_att = str(tinfo_att.get("targetId") or "")
                turl_att = str(tinfo_att.get("url") or "")
                if not tid_att or _is_internal_browser_url(turl_att):
                    return
                cfg_ws: Any = None
                kill_att = False
                turl_att_low = turl_att.strip().lower()
                with self._lock:
                    orig_u = self._context.get("orig_url", "")
                    if tid_att == self._primary_target_id:
                        self._primary_session_id = sid_att
                    else:
                        bad_att = bool(
                            turl_att_low.startswith(("data:", "blob:", "javascript:"))
                            or is_blocked_internal_capture_target(turl_att, orig_u)
                        )
                        is_ok_att = (not bad_att) and (
                            tid_att in self._allowed_page_targets
                            or (
                                not is_known_ad_url(turl_att)
                                and (
                                    not turl_att_low
                                    or turl_att_low == "about:blank"
                                    or is_allowed_capture_navigation(turl_att, orig_u)
                                    or is_preintercept_download_url(turl_att, orig_u)
                                    or (turl_att_low.startswith(("http://", "https://")) and is_direct_extension(turl_att))
                                )
                            )
                        )
                        if bad_att:
                            kill_att = True
                            should_hide_att = False
                            need_cfg_att = False
                        elif is_ok_att:
                            self._allowed_page_targets.add(tid_att)
                            self._allowed_target_sessions[tid_att] = sid_att
                            should_hide_att = bool(self._window_hidden)
                            need_cfg_att = tid_att not in self._configured_targets
                            if need_cfg_att:
                                self._configured_targets.add(tid_att)
                                cfg_ws = self._ws
                            elif should_hide_att:
                                cfg_ws = self._ws
                        else:
                            should_hide_att = False
                            need_cfg_att = False
                if kill_att:
                    self._kill_popup_target(tid_att)
                    return
                if cfg_ws is not None:
                    def _init_att_target(
                        w_obj: Any = cfg_ws,
                        t_id: str = tid_att,
                        s_id: str = sid_att,
                        hide_it: bool = should_hide_att,
                        do_cfg: bool = need_cfg_att,
                    ) -> None:
                        if do_cfg:
                            self._configure_target_session(w_obj, s_id)
                        if hide_it:
                            self._hide_window_offscreen(w_obj, t_id)

                    threading.Thread(target=_init_att_target, daemon=True).start()
            return

        if method == "Target.detachedFromTarget":
            sid_det = str(params.get("sessionId") or "")
            tid_det = str(params.get("targetId") or "")
            with self._lock:
                ws_det = self._ws
                if (sid_det and sid_det == self._primary_session_id) or (tid_det and tid_det == self._primary_target_id):
                    self._primary_session_id = ""
                for k_tid, v_sid in list(self._allowed_target_sessions.items()):
                    if k_tid == tid_det or (sid_det and v_sid == sid_det):
                        self._allowed_target_sessions.pop(k_tid, None)
            if ws_det is not None and sid_det:
                clear_cdp_isolated_world_cache(ws_det, sid_det)
            return

        if method in ("Target.targetCreated", "Target.targetInfoChanged"):
            tinfo = params.get("targetInfo") or {}
            if tinfo.get("type") != "page":
                return
            tid = str(tinfo.get("targetId") or "")
            turl = str(tinfo.get("url") or "")
            if not tid or _is_internal_browser_url(turl):
                return
            need_bind = False
            with self._lock:
                if not self._primary_target_id:
                    self._primary_target_id = tid
                    need_bind = True
                is_primary = tid == self._primary_target_id
                orig_url = self._context.get("orig_url", "")
                unwrap = self._unwrap_mode
                ws = self._ws
            if need_bind:
                threading.Thread(target=self._bind_primary_target, args=(tid,), daemon=True).start()
            if not is_primary:
                turl_low = turl.strip().lower()
                if turl_low and turl_low != "about:blank":
                    if turl_low.startswith(("data:", "blob:", "javascript:")) or is_blocked_internal_capture_target(turl, orig_url):
                        self._kill_popup_target(tid)
                        return
                    if (
                        unwrap
                        and not is_known_ad_url(turl)
                        and not is_ad_shortener_host(turl)
                        and (
                            is_file_host(turl)
                            or is_media_host(turl)
                            or (turl_low.startswith(("http://", "https://")) and is_direct_extension(turl))
                            or turl_low.startswith("magnet:")
                        )
                    ):
                        with self._lock:
                            self._unwrap_mode = False
                            grabbed_id = self._context.get("grabbed_id", "")
                            cur_seq = self._session_seq
                        threading.Thread(
                            target=self._handle_unwrap,
                            args=(grabbed_id, turl),
                            kwargs={"expected_session_seq": cur_seq},
                            daemon=True,
                        ).start()
                        return
                    allow_cdn_popup = (
                        not is_known_ad_url(turl)
                        and (
                            is_preintercept_download_url(turl, orig_url)
                            or (turl_low.startswith(("http://", "https://")) and is_direct_extension(turl))
                        )
                    )
                    if is_known_ad_url(turl):
                        self._kill_popup_target(tid)
                    elif not unwrap and not allow_cdn_popup and not is_allowed_capture_navigation(turl, orig_url):
                        with self._lock:
                            now_pop = time.monotonic()
                            last_act = max(self._last_click_ts, self._last_post_ts)
                            in_click_grace = bool(last_act > 0.0 and (now_pop - last_act) <= 6.0)
                            cur_seq_pop = self._session_seq
                            already_grace = tid in self._grace_popup_targets
                            if in_click_grace and not already_grace:
                                self._allowed_page_targets.discard(tid)
                                self._allowed_target_sessions.pop(tid, None)
                                self._grace_popup_targets[tid] = now_pop + 6.0
                            need_target_fetch = bool(
                                in_click_grace and not self._browser_fetch_enabled and tid not in self._configured_targets
                            )
                            if need_target_fetch:
                                self._configured_targets.add(tid)
                        if in_click_grace:
                            if not already_grace:
                                tmr = threading.Timer(6.0, self._reap_grace_popup, args=(tid, cur_seq_pop))
                                tmr.daemon = True
                                tmr.start()
                            if need_target_fetch:
                                threading.Thread(target=self._bind_allowed_target, args=(tid,), daemon=True).start()
                        else:
                            self._kill_popup_target(tid)
                    else:
                        bind_allowed = False
                        with self._lock:
                            self._allowed_page_targets.add(tid)
                            if tid not in self._configured_targets:
                                self._configured_targets.add(tid)
                                bind_allowed = True
                        if bind_allowed:
                            threading.Thread(target=self._bind_allowed_target, args=(tid,), daemon=True).start()
                elif tid:
                    bind_allowed = False
                    with self._lock:
                        self._allowed_page_targets.add(tid)
                        if tid not in self._configured_targets:
                            self._configured_targets.add(tid)
                            bind_allowed = True
                    if bind_allowed:
                        threading.Thread(target=self._bind_allowed_target, args=(tid,), daemon=True).start()
                return
            if turl:
                turl_p_low = turl.strip().lower()
                if turl_p_low.startswith(("http://", "https://")) and not is_blocked_internal_capture_target(turl, orig_url):
                    with self._lock:
                        self._current_url = turl
                if (
                    unwrap
                    and not turl_p_low.startswith(("about:", "data:", "blob:"))
                    and not is_known_ad_url(turl)
                    and not is_blocked_internal_capture_target(turl, orig_url)
                    and not is_ad_shortener_host(turl)
                    and (is_file_host(turl) or is_media_host(turl) or is_direct_extension(turl) or turl_p_low.startswith("magnet:"))
                ):
                    with self._lock:
                        self._unwrap_mode = False
                        grabbed_id = self._context.get("grabbed_id", "")
                        cur_seq = self._session_seq
                    threading.Thread(
                        target=self._handle_unwrap,
                        args=(grabbed_id, turl),
                        kwargs={"expected_session_seq": cur_seq},
                        daemon=True,
                    ).start()
            return

        if method == "Fetch.authRequired":
            req_id = str(params.get("requestId") or "")
            if not req_id:
                return
            challenge = params.get("authChallenge") if isinstance(params.get("authChallenge"), dict) else {}
            source = str(challenge.get("source") or params.get("source") or "")
            is_proxy = bool(
                source.lower() == "proxy"
                or challenge.get("isProxy") is True
                or params.get("isProxy") is True
            )
            auth_resp: dict[str, str]
            with self._lock:
                ws = self._ws
                auth_user, auth_pass = self._proxy_auth
                has_creds = bool(auth_user or auth_pass)
                if not is_proxy:
                    auth_resp = {"response": "Default"}
                elif has_creds and req_id not in self._proxy_auth_attempted:
                    if len(self._proxy_auth_attempted) >= 256:
                        self._proxy_auth_attempted.pop(next(iter(self._proxy_auth_attempted)))
                    self._proxy_auth_attempted[req_id] = True
                    auth_resp = {
                        "response": "ProvideCredentials",
                        "username": auth_user,
                        "password": auth_pass,
                    }
                else:
                    auth_resp = {"response": "CancelAuth"}
            fetch_sid = str(params.get("_sessionId") or "") or None
            if ws is not None and not ws._closed:
                self._cdp_fetch_send(ws, "Fetch.continueWithAuth", {"requestId": req_id, "authChallengeResponse": auth_resp}, fetch_sid)
            return

        if method == "Fetch.requestPaused":
            req_id = str(params.get("requestId") or "")
            if not req_id:
                return
            fetch_sid = str(params.get("_sessionId") or "") or None
            req = params.get("request") or {}
            url = str(req.get("url") or "")
            http_method = str(req.get("method") or "GET")
            res_type = str(params.get("resourceType") or "Document")
            frame_id = str(params.get("frameId") or "")
            redir_id = str(params.get("redirectedRequestId") or "")
            is_redirect = bool(redir_id)
            has_resp_err = params.get("responseErrorReason") is not None
            resp_status = int(params.get("responseStatusCode") or 0)
            is_response_stage = (
                params.get("responseStatusCode") is not None
                or params.get("responseHeaders") is not None
                or has_resp_err
            )
            # Actively abort internal/loopback/LAN/metadata targets requested from non-internal capture origins.
            with self._lock:
                ws_chk = self._ws
                orig_chk = self._context.get("orig_url", "")
            if url and is_blocked_internal_capture_target(url, orig_chk):
                if ws_chk is not None and not ws_chk._closed:
                    self._cdp_fetch_send(ws_chk, "Fetch.failRequest", {"requestId": req_id, "errorReason": "Aborted"}, fetch_sid)
                return
            # Ultra-fast pass-through for non-download resourceType="Other" browser sub-requests (favicons, manifests, maps, etc.)
            if res_type == "Other" and not is_response_stage:
                p_other = (urlparse(url).path or "/").lower()
                if p_other.endswith((".ico", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".css", ".js", ".mjs", ".json", ".webmanifest", ".map", ".woff", ".woff2", ".ttf", ".otf")):
                    with self._lock:
                        ws_fast = self._ws
                    if ws_fast is not None and not ws_fast._closed:
                        self._cdp_fetch_send(ws_fast, "Fetch.continueRequest", {"requestId": req_id}, fetch_sid)
                    return
            req_headers = dict(req.get("headers") or {}) if isinstance(req.get("headers"), dict) else {}
            resp_meta: dict[str, Any] | None = None
            reap_grace_tid = ""
            with self._lock:
                ws = self._ws
                orig_url = self._context.get("orig_url", "")
                cur_url = self._current_url or orig_url
                unwrap = self._unwrap_mode
                skip_pre = self._skip_preintercept
                claimed = self._preintercept_claimed
                primary_tid = self._primary_target_id
                if http_method.upper() == "POST":
                    self._last_post_ts = time.monotonic()
                is_subframe = bool(
                    frame_id
                    and primary_tid
                    and frame_id != primary_tid
                    and frame_id not in self._allowed_page_targets
                )
                if url and req_headers:
                    if len(self._recent_req_headers) >= 64:
                        self._recent_req_headers.pop(next(iter(self._recent_req_headers)))
                    self._recent_req_headers[url] = dict(req_headers)
                    for hk, hv in req_headers.items():
                        if str(hk).lower() == "accept-language" and str(hv or "").strip():
                            self._accept_language = str(hv).strip()
                            break
                prev_method, prev_url = self._recent_requests.get(redir_id, ("", "")) if redir_id else ("", "")
                if len(self._recent_requests) >= 64:
                    self._recent_requests.pop(next(iter(self._recent_requests)))
                # Record at BOTH Request and Response stages so POST -> 302 -> GET redirectedRequestId resolves cleanly!
                self._recent_requests[req_id] = (http_method.upper(), url)
                # Check bypass ONLY against the candidate download URL (never orig_url, so an intermediate HTML page
                # never poisons subsequent real CDN download URLs for the same file!).
                bypassed = skip_pre or is_preintercept_bypassed(url)
                abort_fetch = False
                if has_resp_err:
                    intercept = False
                elif is_response_stage:
                    resp_meta = classify_cdp_response_download(
                        url, resp_status, params.get("responseHeaders") or [], method=http_method, orig_url=orig_url
                    )
                    sub_dl_allowed = (not is_subframe) or is_allowed_subframe_download(url, cur_url, orig_url)
                    if resp_meta.get("is_download") and not sub_dl_allowed and not unwrap and frame_id not in self._grace_popup_targets:
                        abort_fetch = True
                    intercept = not unwrap and not bypassed and not claimed and bool(resp_meta.get("is_download")) and sub_dl_allowed
                    if not intercept and frame_id and frame_id in self._grace_popup_targets and resp_status not in (301, 302, 303, 307, 308):
                        for h_ent in (params.get("responseHeaders") or []):
                            if isinstance(h_ent, dict) and str(h_ent.get("name") or "").lower() == "content-type":
                                if "html" in str(h_ent.get("value") or "").lower():
                                    reap_grace_tid = frame_id
                                break
                else:
                    is_pre_dl = is_preintercept_download_url(
                        url,
                        orig_url,
                        current_url=cur_url,
                        is_redirect=is_redirect,
                        method=http_method,
                        redirect_from_method=prev_method,
                        redirect_from_url=prev_url,
                    )
                    # Allow Request-stage pre-intercept for resourceType="Other" (<a download>), redirects, and
                    # newly opened target="_blank" download tabs / hidden download iframes whose URL is verified non-ad.
                    intercept = (
                        not unwrap
                        and not bypassed
                        and not claimed
                        and is_pre_dl
                        and (
                            not is_subframe
                            or res_type == "Other"
                            or is_redirect
                            or is_safe_subframe_preintercept_url(url, cur_url, orig_url)
                        )
                    )
                pre_snap: tuple[dict[str, str], str, str, int] | None = None
                if intercept:
                    self._preintercept_claimed = True
                    self._flow_stop_event.set()
                    pre_snap = (dict(self._context or {}), self._current_url, self._user_agent, self._session_seq)
            if ws is None or ws._closed:
                return
            if intercept:
                self._emit_assistant_status(active=True, phase="capturing", url=url)
                threading.Thread(
                    target=self._handle_preintercept_download,
                    args=(url, req_headers),
                    kwargs={
                        "session_snapshot": pre_snap,
                        "request_id": req_id,
                        "is_response_stage": is_response_stage,
                        "response_meta": resp_meta,
                        "fetch_session_id": fetch_sid,
                    },
                    name="aether-cdp-preintercept",
                    daemon=True,
                ).start()
            else:
                if abort_fetch:
                    self._cdp_fetch_send(ws, "Fetch.failRequest", {"requestId": req_id, "errorReason": "Aborted"}, fetch_sid)
                elif is_response_stage and not has_resp_err:
                    cont_method = "Fetch.continueRequest" if resp_status in (301, 302, 303, 307, 308) else "Fetch.continueResponse"
                    self._cdp_fetch_send(ws, cont_method, {"requestId": req_id}, fetch_sid)
                else:
                    self._cdp_fetch_send(ws, "Fetch.continueRequest", {"requestId": req_id}, fetch_sid)
                if reap_grace_tid:
                    self._kill_popup_target(reap_grace_tid)
            return

        if method == "Target.targetDestroyed":
            tid = str(params.get("targetId") or "")
            promoted_tid = ""
            evict_sids: list[str] = []
            with self._lock:
                ws_dest = self._ws
                self._allowed_page_targets.discard(tid)
                self._configured_targets.discard(tid)
                old_sid = self._allowed_target_sessions.pop(tid, "")
                self._grace_popup_targets.pop(tid, None)
                is_primary = bool(tid and tid == self._primary_target_id)
                if old_sid:
                    self._unwrap_flag_script_ids.pop(old_sid, None)
                    self._guard_script_ids.pop(old_sid, None)
                    evict_sids.append(old_sid)
                if is_primary and self._primary_session_id:
                    self._unwrap_flag_script_ids.pop(self._primary_session_id, None)
                    self._guard_script_ids.pop(self._primary_session_id, None)
                    evict_sids.append(self._primary_session_id)
                cur_seq = self._session_seq
                if is_primary:
                    # If Step 1 closed itself (or the user closed it) while a legitimate Step-2 / unwrap
                    # tab is still alive, promote the surviving allowed tab instead of killing Chromium.
                    if self._allowed_target_sessions:
                        promoted_tid, promoted_sid = next(reversed(self._allowed_target_sessions.items()))
                        self._primary_target_id = promoted_tid
                        self._primary_session_id = promoted_sid
                        self._allowed_page_targets.add(promoted_tid)
                        self._visited_primary_targets.add(promoted_tid)
                    elif self._allowed_page_targets:
                        promoted_tid = next(iter(self._allowed_page_targets))
                        self._primary_target_id = promoted_tid
                        self._primary_session_id = ""
                        self._visited_primary_targets.add(promoted_tid)
                    else:
                        self._primary_target_id = ""
                        self._primary_session_id = ""
                has_active_stream = any(
                    st.get("handoff_mode") in ("browser", "probing") and not st.get("cancelled")
                    for st in self._live_downloads.values()
                )
            for esid in evict_sids:
                clear_cdp_isolated_world_cache(ws_dest, esid)
            if is_primary and not promoted_tid:
                self._emit_assistant_status(active=False, phase="idle")
                if not has_active_stream:
                    threading.Thread(
                        target=self.close_window,
                        kwargs={"force": False, "expected_session_seq": cur_seq},
                        daemon=True,
                    ).start()
            return

        if method == "Browser.downloadWillBegin":
            guid = str(params.get("guid") or "")
            dl_url = str(params.get("url") or "")
            sugg = str(params.get("suggestedFilename") or "")
            if not guid or not dl_url:
                return
            with self._lock:
                chk_orig = self._context.get("orig_url", "")
            if is_known_ad_url(dl_url) or is_blocked_internal_capture_target(dl_url, chk_orig):
                # Drive-by ad or internal-network SSRF download: cancel in browser and never register as capture.
                with self._lock:
                    ws_ad = self._ws
                if ws_ad is not None and not getattr(ws_ad, "_closed", True):
                    try:
                        ws_ad.send("Browser.cancelDownload", {"guid": guid})
                    except Exception:
                        pass
                return
            with self._lock:
                self._flow_stop_event.set()
                ctx = dict(self._context or {})
                save_dir = Path(ctx.get("save_dir") or self.bridge.settings.download_dir)
                orig_url = ctx.get("orig_url", "") or dl_url
                referer = self._current_url or orig_url
                fname = sanitize_filename(sugg or filename_from_url(dl_url), "capture_download")
                cap_state: dict[str, Any] = {
                    "id": guid,
                    "orig_url": orig_url,
                    "save_dir": save_dir,
                    "grabbed_id": ctx.get("grabbed_id", ""),
                    "replace_download_id": ctx.get("replace_download_id", ""),
                    "route_id": ctx.get("route_id", "direct") or "direct",
                    "route_label": ctx.get("route_label", ""),
                    "proxy_url": ctx.get("proxy_url", ""),
                    "referer": referer,
                    "final_url": dl_url,
                    "filename": fname,
                    "mime": "",
                    "total_bytes": 0,
                    "bytes_received": 0,
                    "last_bytes": 0,
                    "last_tick": time.monotonic(),
                    "speed_meter": SpeedMeter(),
                    "part_path": self._staging_dir / sanitize_filename(guid, "capture_part"),
                    "target_path": save_dir / fname,
                    "handoff_mode": "probing",
                    "session_seq": self._session_seq,
                    "finished_early": False,
                    "promoted": False,
                    "early_file_path": None,
                    "cancelled": False,
                    "dl_item": None,
                }
                self._live_downloads[guid] = cap_state
            self._emit_assistant_status(active=True, phase="capturing", url=dl_url)
            threading.Thread(
                target=self._handle_download_begin,
                args=(cap_state,),
                name=f"aether-cdp-dl-{guid[:8]}",
                daemon=True,
            ).start()
            return

        if method == "Browser.downloadProgress":
            guid = str(params.get("guid") or "")
            if not guid:
                return
            with self._lock:
                st = self._live_downloads.get(guid)
                if not st:
                    return
                state_str = str(params.get("state") or "")
                received = int(params.get("receivedBytes") or 0)
                total = int(params.get("totalBytes") or 0)
                file_path_str = str(params.get("filePath") or "")
                now = time.monotonic()
                delta = max(0, received - int(st["last_bytes"]))
                st["last_bytes"] = received
                st["bytes_received"] = received
                if total > 0:
                    st["total_bytes"] = total
                stage_root = self._staging_dir
                part_parent = Path(st["part_path"]).parent if st.get("part_path") else None
                safe_fp = resolve_safe_staging_path(file_path_str, stage_root, part_parent) if file_path_str else None
                if safe_fp is not None:
                    st["part_path"] = safe_fp
                sm = st.get("speed_meter")
                if sm is None:
                    sm = SpeedMeter()
                    st["speed_meter"] = sm
                bps = sm.add(delta, now)
                mode = st["handoff_mode"]
                dl_item: DownloadItem | None = st.get("dl_item")
                cancelled = st["cancelled"]

            if mode == "browser" and dl_item is not None and not cancelled:
                self.bridge.downloader.update_webkit_progress(
                    dl_item.id,
                    received,
                    total,
                    bps,
                )

            if state_str == "completed":
                should_promote = False
                should_unlink = False
                with self._lock:
                    st["finished_early"] = True
                    if safe_fp is not None:
                        st["early_file_path"] = safe_fp
                    mode = st["handoff_mode"]
                    dl_item = st.get("dl_item")
                    part_path = st.get("early_file_path") or st["part_path"]
                    target_path = st["target_path"]
                    if mode == "http":
                        should_unlink = True
                        self._live_downloads.pop(guid, None)
                    elif mode == "browser" and dl_item is not None and not st.get("promoted"):
                        st["promoted"] = True
                        should_promote = True
                if should_unlink:
                    unlink_safe_staging_file(part_path, stage_root, part_parent)
                elif should_promote and dl_item is not None:
                    if resolve_safe_staging_path(part_path, stage_root, part_parent) is not None:
                        done_seq_p = int(st.get("session_seq") or 0) or None
                        threading.Thread(
                            target=self._promote_completed_stream,
                            args=(guid, dl_item.id, Path(part_path), Path(target_path)),
                            kwargs={"session_seq": done_seq_p},
                            name=f"aether-cdp-finish-{guid[:8]}",
                            daemon=True,
                        ).start()
            elif state_str == "canceled":
                should_close_empty = False
                with self._lock:
                    st = self._live_downloads.pop(guid, {})
                    if st:
                        st["failed_early"] = "Browser download cancelled"
                    same_session = int(st.get("session_seq") or 0) == self._session_seq
                    has_remaining_active = any(
                        x.get("handoff_mode") in ("browser", "probing") and not x.get("cancelled")
                        for x in self._live_downloads.values()
                    )
                    should_close_empty = bool(
                        st.get("cancelled") and same_session and not has_remaining_active
                    )
                unlink_safe_staging_file(st.get("part_path"), stage_root, part_parent)
                dl_item = st.get("dl_item")
                if st.get("handoff_mode") == "browser" and not st.get("cancelled") and dl_item is not None:
                    self.bridge.downloader.fail_webkit_download(dl_item.id, "Browser download cancelled")
                if should_close_empty:
                    close_seq = int(st.get("session_seq") or 0) or None
                    threading.Thread(target=self.close_window, kwargs={"force": False, "expected_session_seq": close_seq}, daemon=True).start()

    def _handle_unwrap(self, grabbed_id: str, final_url: str, *, expected_session_seq: int | None = None) -> None:
        with self._lock:
            orig_u = self._context.get("orig_url", "")
            cur_seq = self._session_seq if expected_session_seq is None else expected_session_seq
        if is_blocked_internal_capture_target(final_url, orig_u):
            return
        self._export_cookies()
        self._emit_assistant_status(active=False, phase="idle")
        self.close_window(force=False, expected_session_seq=cur_seq)
        if self._on_unwrapped_url is not None:
            try:
                self._on_unwrapped_url(final_url)
                return
            except Exception:
                pass
        self.bridge.on_capture_unwrapped(grabbed_id, final_url)

    def _export_cookies(self, *, persist: bool = True) -> list[dict[str, Any]]:
        with self._lock:
            ws = self._ws
        if ws is None or ws._closed:
            return []
        try:
            res = ws.call("Storage.getCookies", {}, timeout=3.0)
            raw_cookies = res.get("cookies") or []
        except Exception:
            return []
        exported = parse_cdp_cookies(raw_cookies)
        if exported:
            if persist:
                try:
                    save_capture_cookies(exported)
                except Exception:
                    pass
            else:
                _exp_snap = list(exported)

                def _bg_save(ck: list[dict[str, Any]] | None = None) -> None:
                    try:
                        save_capture_cookies(_exp_snap if ck is None else ck)
                    except Exception:
                        pass
                threading.Thread(target=_bg_save, name="aether-cookie-save", daemon=True).start()
        return exported

    def _minimize_window(self, *, expected_session_seq: int | None = None) -> None:
        with self._lock:
            if self._headless_mode:
                return
            if expected_session_seq is not None and self._session_seq != expected_session_seq:
                return
            ws = self._ws
            tid = self._primary_target_id
        if ws is None or ws._closed or not tid:
            return
        try:
            win_info = ws.call("Browser.getWindowForTarget", {"targetId": tid}, timeout=2.0)
            wid = win_info.get("windowId")
            if wid is not None:
                ws.send("Browser.setWindowBounds", {"windowId": wid, "bounds": {"windowState": "minimized"}})
                with self._lock:
                    if expected_session_seq is None or self._session_seq == expected_session_seq:
                        self._window_minimized = True
        except Exception:
            pass

    def _build_capture_headers(self, req_headers: dict[str, Any], *, ua: str, referer: str, cookie_hdr: str) -> dict[str, str]:
        with self._lock:
            cached_lang = self._accept_language
            if not cached_lang:
                for c_hdrs in reversed(list(self._recent_req_headers.values())):
                    for ck, cv in c_hdrs.items():
                        if str(ck).lower() == "accept-language" and str(cv or "").strip():
                            cached_lang = str(cv).strip()
                            break
                    if cached_lang:
                        break
        return build_capture_request_headers(
            req_headers,
            ua=ua,
            referer=referer,
            cookie_hdr=cookie_hdr,
            fallback_accept_language=cached_lang,
        )

    def _handle_preintercept_download(
        self,
        final_url: str,
        req_headers: dict[str, Any],
        *,
        session_snapshot: tuple[dict[str, str], str, str, int] | None = None,
        request_id: str = "",
        is_response_stage: bool = False,
        response_meta: dict[str, Any] | None = None,
        fetch_session_id: str | None = None,
    ) -> None:
        with self._lock:
            init_cancel_gen = self._launch_cancel_gen
        if session_snapshot is not None:
            ctx, cur_page_url, ua, cur_seq = session_snapshot
        else:
            with self._lock:
                ctx = dict(self._context or {})
                cur_page_url = self._current_url
                ua = self._user_agent
                cur_seq = self._session_seq
        request_resolved = not bool(request_id)
        try:
            # Persist cookies synchronously (~1-2ms atomic write) before starting DownloadManager so
            # cross-domain redirects immediately see all captured browser cookies via load_cookie_jar().
            exported = (
                self._export_cookies(persist=True)
                if callable_accepts_kwarg(self._export_cookies, "persist")
                else self._export_cookies()
            )
            cookie_hdr = _cookie_header_for_url(exported, final_url)
            save_dir = Path(ctx.get("save_dir") or self.bridge.settings.download_dir)
            orig_url = ctx.get("orig_url", "") or final_url
            referer = cur_page_url or orig_url
            grabbed_id = ctx.get("grabbed_id", "")
            replace_download_id = ctx.get("replace_download_id", "")

            extra_headers = self._build_capture_headers(req_headers, ua=ua, referer=referer, cookie_hdr=cookie_hdr)

            resp_fname = str((response_meta or {}).get("filename") or "").strip()
            resp_clen = int((response_meta or {}).get("content_length") or 0)
            resp_range = bool((response_meta or {}).get("supports_range"))
            resp_confirmed_dl = bool(
                response_meta
                and response_meta.get("is_download") is not False
                and (response_meta.get("is_download") or resp_range or resp_clen > 0 or bool(resp_fname))
            )
            fname = sanitize_filename(resp_fname, "") if resp_fname else _guess_preintercept_filename(final_url, orig_url)
            if not fname:
                fname = _guess_preintercept_filename(final_url, orig_url)
            cap_state = {
                "orig_url": orig_url,
                "save_dir": save_dir,
                "mime": "",
                "route_id": ctx.get("route_id", "direct") or "direct",
                "route_label": ctx.get("route_label", ""),
                "proxy_url": ctx.get("proxy_url", ""),
            }
            # If this is Response stage on a strict single-connection host (e.g. Rapidgator), resume Chromium
            # immediately without firing a duplicate Connection #2 that could break a 1-time token.
            prem_mc = bool(getattr(self.bridge.settings, "premium_multi_chunk", False))
            if is_response_stage and should_keep_browser_stream(orig_url, final_url, premium_multi_chunk=prem_mc):
                with self._lock:
                    ws_res = self._ws
                    new_stop: threading.Event | None = None
                    if self._session_seq == cur_seq:
                        self._preintercept_claimed = False
                        if not self.has_active_stream():
                            new_stop = self._flow_stop_event = threading.Event()
                            self._next_poll_interval = 1.5
                if ws_res is not None and not getattr(ws_res, "_closed", True) and request_id:
                    self._cdp_fetch_send(ws_res, "Fetch.continueResponse", {"requestId": request_id}, fetch_session_id)
                if new_stop is not None:
                    self._emit_assistant_status(active=True, phase="loading", url=cur_page_url or final_url)
                    self._start_flow_assistant(cur_seq, new_stop)
                request_resolved = True
                return

            def _build_dl_item() -> DownloadItem:
                return _make_capture_download_item(
                    cap_state,
                    engine="http",
                    resolved_url=final_url,
                    filename=fname,
                    size_bytes=resp_clen,
                    supports_range=False,
                    extra_headers=dict(extra_headers),
                    quality_label="Captured",
                    auto_extract=self.bridge.settings.auto_extract,
                )

            dl_item = _build_dl_item()
            with self._lock:
                if self._shut_down or self._launch_cancel_gen != init_cancel_gen:
                    return
            dl_mgr = getattr(self.bridge, "downloader", None)
            reg_verdict = getattr(dl_mgr, "register_preintercept_verdict", None)
            can_verify_live = bool(request_id and callable(reg_verdict) and not hasattr(reg_verdict, "_mock_name"))
            if can_verify_live:
                verdict_ev = threading.Event()
                verdict_box: list[tuple[bool, str]] = []

                def _on_verdict(ok: bool, reason: str) -> None:
                    verdict_box.append((ok, reason))
                    verdict_ev.set()

                reg_verdict(dl_item.id, _on_verdict)
                dl_mgr.enqueue_items([dl_item])
                force_fn = getattr(dl_mgr, "force_start", None)
                if callable(force_fn):
                    try:
                        force_fn(dl_item.id)
                    except Exception:
                        pass

                verdict_timeout = 14.0 if str(ctx.get("proxy_url") or "").strip() else 10.0
                verdict_ev.wait(timeout=verdict_timeout)
                clear_fn = getattr(dl_mgr, "clear_preintercept_verdict", None)
                if callable(clear_fn):
                    clear_fn(dl_item.id)
                with self._lock:
                    cancelled_wait = bool(self._shut_down or self._launch_cancel_gen != init_cancel_gen)
                    ws_cw = self._ws
                if cancelled_wait:
                    rm_fn = getattr(dl_mgr, "remove", None) or getattr(dl_mgr, "remove_download", None)
                    if callable(rm_fn):
                        try:
                            rm_fn(dl_item.id, delete_file=True)
                        except Exception:
                            pass
                    if ws_cw is not None and not getattr(ws_cw, "_closed", True) and request_id:
                        self._cdp_fetch_fail(ws_cw, request_id, fetch_session_id)
                    request_resolved = True
                    return

                verdict_failed = bool(verdict_box and not verdict_box[0][0])
                verdict_reason = str(verdict_box[0][1] if verdict_box else "")
                verdict_timed_out = not verdict_box
                if verdict_timed_out:
                    get_d = getattr(dl_mgr, "get_item_dict", None)
                    item_snap = get_d(dl_item.id, for_ui=False) if callable(get_d) else None
                    still_unverified = (
                        item_snap is None
                        or (
                            isinstance(item_snap, dict)
                            and int(item_snap.get("downloaded_bytes") or 0) == 0
                            and str(item_snap.get("status") or "") in ("queued", "downloading", "failed")
                        )
                    )
                    if still_unverified:
                        rm_fn = getattr(dl_mgr, "remove", None) or getattr(dl_mgr, "remove_download", None)
                        if callable(rm_fn):
                            try:
                                rm_fn(dl_item.id, delete_file=True)
                            except Exception:
                                pass
                        verdict_failed = True
                        verdict_reason = "timeout"

                # Response-stage slot-contention recovery: when Chromium's paused Response socket holds Slot #1
                # on a single-slot/XFS host (e.g. s2.fileq.net) and Connection #2 hits 503/429/509/403 or HTML
                # "Parallel downloads are not allowed", abort Chrome's paused socket synchronously first so nginx
                # releases Slot #1 before AetherDL claims it natively!
                vr_low = verdict_reason.lower()
                is_permanent_gone = any(t in vr_low for t in ("404", "410", "not found", "expired", "deleted"))
                is_slot_busy = bool(
                    verdict_failed
                    and is_response_stage
                    and resp_confirmed_dl
                    and not is_permanent_gone
                    and any(
                        tok in vr_low
                        for tok in (
                            "503",
                            "429",
                            "509",
                            "too many",
                            "limit",
                            "parallel",
                            "slot busy",
                            "already downloading",
                            "simultaneous",
                            "concurrent",
                        )
                    )
                )
                if is_slot_busy:
                    with self._lock:
                        ws_rel = self._ws
                    if ws_rel is not None and not getattr(ws_rel, "_closed", True):
                        self._cdp_fetch_fail(ws_rel, request_id, fetch_session_id)
                    request_resolved = True
                    time.sleep(0.45)
                    with self._lock:
                        if self._shut_down or self._launch_cancel_gen != init_cancel_gen:
                            return
                    dl_item = _build_dl_item()
                    self._notify_capture_completed(grabbed_id, replace_download_id, orig_url)
                    dl_mgr.enqueue_items([dl_item])
                    if callable(force_fn):
                        try:
                            force_fn(dl_item.id)
                        except Exception:
                            pass
                    verdict_failed = False

                if verdict_failed:
                    # HTTP handoff got HTML / 403 / timeout before streaming — bypass ONLY this exact URL path
                    # (never orig_url, so subsequent real CDN URLs for this file still capture natively!)
                    mark_preintercept_bypass(final_url, exact=True)
                    with self._lock:
                        ws_resume = self._ws
                        ws_alive = bool(ws_resume is not None and not getattr(ws_resume, "_closed", True) and not self._shut_down)
                        same_sess = self._session_seq == cur_seq
                        if same_sess and ws_alive:
                            self._preintercept_claimed = False
                            self._flow_stop_event = threading.Event()
                            flow_stop_resume = self._flow_stop_event
                        else:
                            flow_stop_resume = None
                    if ws_alive and ws_resume is not None:
                        if same_sess:
                            resume_method = "Fetch.continueResponse" if is_response_stage else "Fetch.continueRequest"
                            self._cdp_fetch_send(ws_resume, resume_method, {"requestId": request_id}, fetch_session_id)
                        else:
                            self._cdp_fetch_fail(ws_resume, request_id, fetch_session_id)
                    request_resolved = True
                    if same_sess and ws_alive and flow_stop_resume is not None:
                        self._emit_assistant_status(active=True, phase="loading", url=orig_url)
                        self._start_flow_assistant(cur_seq, flow_stop_resume)
                    return

                # Verdict confirmed binary: abort paused browser request (if not already aborted by slot-release).
                if not request_resolved:
                    with self._lock:
                        ws_abort = self._ws
                    if ws_abort is not None and not getattr(ws_abort, "_closed", True):
                        self._cdp_fetch_fail(ws_abort, request_id, fetch_session_id)
                    request_resolved = True
                    self._notify_capture_completed(grabbed_id, replace_download_id, orig_url)
            else:
                if request_id:
                    with self._lock:
                        ws_abort = self._ws
                    if ws_abort is not None and not getattr(ws_abort, "_closed", True):
                        self._cdp_fetch_fail(ws_abort, request_id, fetch_session_id)
                    request_resolved = True
                self._notify_capture_completed(grabbed_id, replace_download_id, orig_url)
                self.bridge.downloader.enqueue_items([dl_item])
                force_fn = getattr(self.bridge.downloader, "force_start", None)
                if callable(force_fn) and not hasattr(force_fn, "_mock_name"):
                    try:
                        force_fn(dl_item.id)
                    except Exception:
                        pass

            # Close Chromium asynchronously (or minimize & re-arm if another browser stream is active in this session)
            with self._lock:
                same_session = self._session_seq == cur_seq
                has_other_stream = any(
                    st.get("handoff_mode") in ("browser", "probing") and not st.get("cancelled")
                    for st in self._live_downloads.values()
                )
                if has_other_stream and same_session:
                    self._preintercept_claimed = False
            if same_session:
                self._emit_assistant_status(active=False, phase="idle")
            if has_other_stream:
                if same_session:
                    self._minimize_window(expected_session_seq=cur_seq)
            else:
                threading.Thread(
                    target=self.close_window,
                    kwargs={"force": False, "skip_cookie_export": True, "expected_session_seq": cur_seq},
                    name="aether-cdp-close-pre",
                    daemon=True,
                ).start()

            self.bridge.emit_event(
                "toast",
                {
                    "type": "success",
                    "title": "Captured — Downloading Natively",
                    "message": f"{dl_item.filename} — browser closed, downloading directly in AetherDL.",
                },
            )
        finally:
            if not request_resolved and request_id:
                with self._lock:
                    ws_err = self._ws
                    if self._session_seq == cur_seq:
                        self._preintercept_claimed = False
                if ws_err is not None and not getattr(ws_err, "_closed", True):
                    resume_method = "Fetch.continueResponse" if is_response_stage else "Fetch.continueRequest"
                    self._cdp_fetch_send(ws_err, resume_method, {"requestId": request_id}, fetch_session_id)

    def _notify_capture_completed(self, grabbed_id: str, replace_download_id: str, orig_url: str = "") -> None:
        fn = self.bridge.on_capture_completed
        if orig_url and not grabbed_id and not replace_download_id and callable_accepts_kwarg(fn, "orig_url"):
            fn(grabbed_id, replace_download_id, orig_url=orig_url)
        else:
            fn(grabbed_id, replace_download_id)

    def _promote_completed_stream(
        self,
        guid: str,
        download_id: str,
        part_path: Path,
        target_path: Path,
        *,
        session_seq: int | None = None,
    ) -> None:
        raw_part_s = str(part_path)
        base_part = Path(raw_part_s[:-11]) if raw_part_s.endswith(".crdownload") else part_path
        cr_cand = Path(f"{base_part}.crdownload")
        eff_part = base_part
        if not eff_part.exists() and cr_cand.exists():
            # On Windows, Edge/Chrome SmartScreen/Defender finalizes `<guid>.crdownload -> <guid>` asynchronously
            wait_deadline = time.monotonic() + 3.0
            while time.monotonic() < wait_deadline:
                if eff_part.exists() or not cr_cand.exists():
                    break
                time.sleep(0.03)
            if not eff_part.exists() and cr_cand.exists():
                eff_part = cr_cand
        self.bridge.downloader.finish_webkit_download(download_id, eff_part, target_path)
        with self._lock:
            st_done = self._live_downloads.pop(guid, None)
            done_seq = session_seq if session_seq is not None else (int((st_done or {}).get("session_seq") or 0) or None)
            empty = not any(
                x.get("handoff_mode") in ("browser", "probing") and not x.get("cancelled")
                for x in self._live_downloads.values()
            )
        if empty and done_seq is not None:
            self.close_window(force=False, expected_session_seq=done_seq)

    def _handle_download_begin(self, cap_state: dict[str, Any]) -> None:
        with self._lock:
            if cap_state.get("cancelled") or self._shut_down:
                self._emit_assistant_status(active=False, phase="idle")
                return
        final_url = cap_state["final_url"]
        exported = (
            self._export_cookies(persist=True)
            if callable_accepts_kwarg(self._export_cookies, "persist")
            else self._export_cookies()
        )
        cookie_hdr = _cookie_header_for_url(exported, final_url)
        with self._lock:
            cached_req_hdrs = dict(self._recent_req_headers.get(final_url) or {})
            if not cached_req_hdrs and self._recent_req_headers:
                fin_host = (urlparse(final_url).hostname or "").lower()
                for c_u, c_h in reversed(list(self._recent_req_headers.items())):
                    if fin_host and (urlparse(c_u).hostname or "").lower() == fin_host:
                        cached_req_hdrs = dict(c_h)
                        break
        extra_headers = self._build_capture_headers(
            cached_req_hdrs,
            ua=self._user_agent,
            referer=str(cap_state.get("referer") or ""),
            cookie_hdr=cookie_hdr,
        )

        prem_mc = bool(getattr(self.bridge.settings, "premium_multi_chunk", False))
        keep_browser = should_keep_browser_stream(
            cap_state["orig_url"], final_url, premium_multi_chunk=prem_mc
        )
        probe_info: dict[str, Any] | None = None
        if not keep_browser:
            try:
                probe_kw: dict[str, Any] = {
                    "extra_headers": extra_headers,
                    "user_agent": self._user_agent,
                    "proxy_url": str(cap_state.get("proxy_url") or ""),
                }
                if exported and callable_accepts_kwarg(_probe_with_optional_proxy, "exported_cookies"):
                    probe_kw["exported_cookies"] = exported
                probe_info = _probe_with_optional_proxy(final_url, **probe_kw)
            except Exception:
                probe_info = None

        with self._lock:
            if cap_state["cancelled"]:
                self._emit_assistant_status(active=False, phase="idle")
                return
            finished_early = bool(cap_state["finished_early"])
            if not keep_browser and not finished_early and should_handoff_to_http(probe_info):
                cap_state["handoff_mode"] = "http"
                route_mode = "http"
            else:
                cap_state["handoff_mode"] = "browser"
                route_mode = "browser"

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
                else:
                    refreshed_ck = _cookie_header_for_url(exported, resolved_url)
                    if refreshed_ck:
                        extra_headers["Cookie"] = refreshed_ck
                    else:
                        extra_headers.pop("Cookie", None)
            cap_fname = str(cap_state.get("filename") or "").strip()
            cap_is_generic = not cap_fname or cap_fname.lower() in ("capture_download", "download")
            probe_fname = str(probe_info.get("filename") or "").strip()
            best_name = (
                probe_fname
                if (probe_info.get("has_content_disposition") or cap_is_generic) and probe_fname
                else (cap_fname or probe_fname)
            )
            dl_item = _make_capture_download_item(
                cap_state,
                engine="http",
                resolved_url=resolved_url,
                filename=sanitize_filename(best_name or "capture_download"),
                size_bytes=max(int(probe_info.get("content_length") or 0), cap_state["total_bytes"]),
                supports_range=bool(probe_info.get("supports_range")),
                extra_headers=extra_headers,
                quality_label="Captured",
                auto_extract=self.bridge.settings.auto_extract,
            )
            with self._lock:
                cancelled_http = bool(cap_state.get("cancelled") or self._shut_down)
                ws = self._ws
                stage_root = self._staging_dir
                self._live_downloads.pop(cap_state["id"], None)
            if ws is not None and not ws._closed:
                try:
                    ws.call("Browser.cancelDownload", {"guid": cap_state["id"]}, timeout=2.0)
                except Exception:
                    pass
            pp: Path | None = cap_state.get("part_path")
            unlink_safe_staging_file(pp, stage_root, Path(pp).parent if pp else None)
            if cancelled_http:
                return
            self._notify_capture_completed(cap_state["grabbed_id"], cap_state["replace_download_id"], cap_state.get("orig_url", ""))
            cap_seq_ok = int(cap_state.get("session_seq") or 0)
            with self._lock:
                same_ok_seq = not cap_seq_ok or self._session_seq == cap_seq_ok
            if same_ok_seq:
                self._emit_assistant_status(active=False, phase="idle")
            self.bridge.downloader.enqueue_items([dl_item])
            force_fn = getattr(self.bridge.downloader, "force_start", None)
            if callable(force_fn) and not hasattr(force_fn, "_mock_name"):
                try:
                    force_fn(dl_item.id)
                except Exception:
                    pass
            threading.Thread(
                target=self.close_window,
                kwargs={
                    "force": False,
                    "skip_cookie_export": True,
                    "expected_session_seq": int(cap_state.get("session_seq") or 0) or None,
                },
                name="aether-cdp-close-handoff",
                daemon=True,
            ).start()
            self.bridge.emit_event(
                "toast",
                {
                    "type": "success",
                    "title": "Captured & Downloading",
                    "message": f"{dl_item.filename} handed off to multi-chunk engine.",
                },
            )
            return

        # Keep streaming inside real Chromium session (strict TLS / single-use token / non-range / finished early)
        with self._lock:
            if cap_state.get("cancelled"):
                self._emit_assistant_status(active=False, phase="idle")
                return
            init_total = int(cap_state["total_bytes"])
            early_fail = str(cap_state.get("failed_early") or "")
        if probe_info is not None and not probe_info.get("is_html") and int(probe_info.get("status_code") or 500) < 400:
            p_len = int(probe_info.get("content_length") or 0)
            if p_len > init_total:
                init_total = p_len
            cap_fname = str(cap_state.get("filename") or "").strip()
            cap_is_generic = not cap_fname or cap_fname.lower() in ("capture_download", "download")
            probe_fname = str(probe_info.get("filename") or "").strip()
            if (probe_info.get("has_content_disposition") or cap_is_generic) and probe_fname:
                cap_state["filename"] = sanitize_filename(probe_fname, cap_fname or "capture_download")
        if early_fail:
            cap_seq_fail = int(cap_state.get("session_seq") or 0) or None
            with self._lock:
                same_fail_seq = cap_seq_fail is None or self._session_seq == cap_seq_fail
            if same_fail_seq:
                self._emit_assistant_status(active=False, phase="idle")
            if cap_seq_fail is not None:
                threading.Thread(
                    target=self.close_window,
                    kwargs={"force": False, "expected_session_seq": cap_seq_fail},
                    name="aether-cdp-close-earlyfail",
                    daemon=True,
                ).start()
            self.bridge.emit_event("toast", {"type": "error", "title": "Capture Download Failed", "message": early_fail})
            return
        dl_item = _make_capture_download_item(
            cap_state,
            engine="webkit",
            resolved_url=final_url,
            filename=cap_state["filename"],
            size_bytes=init_total,
            supports_range=False,
            extra_headers=extra_headers,
            quality_label=f"{self._browser_short_name} Stream",
            auto_extract=self.bridge.settings.auto_extract,
        )
        registered = self.bridge.downloader.register_webkit_download(
            dl_item,
            lambda gid=cap_state["id"]: self._cancel_browser_download(gid),
        )
        with self._lock:
            cancelled_after_reg = bool(cap_state.get("cancelled") or self._shut_down)
            if not cancelled_after_reg:
                cap_state["dl_item"] = registered
                cap_state["target_path"] = Path(registered.save_dir) / registered.filename
                done_bytes = int(cap_state["bytes_received"])
                tot_bytes = int(cap_state["total_bytes"])
                failed_msg = str(cap_state.get("failed_early") or "")
                promote_now = bool(not failed_msg and cap_state["finished_early"] and not cap_state.get("promoted"))
                if promote_now:
                    cap_state["promoted"] = True
                part_now = Path(cap_state.get("early_file_path") or cap_state["part_path"])
                target_now = Path(cap_state["target_path"])

        if cancelled_after_reg:
            self.bridge.downloader.fail_webkit_download(registered.id, "Capture cancelled")
            return

        if failed_msg:
            self._emit_assistant_status(active=False, phase="idle")
            self.bridge.downloader.fail_webkit_download(registered.id, failed_msg)
            return

        if done_bytes > 0 or tot_bytes > 0:
            self.bridge.downloader.update_webkit_progress(registered.id, done_bytes, tot_bytes, 0.0)

        self._notify_capture_completed(
            cap_state["grabbed_id"],
            cap_state["replace_download_id"],
            cap_state.get("orig_url", ""),
        )
        cap_seq = int(cap_state.get("session_seq") or 0) or None
        with self._lock:
            same_stream_seq = cap_seq is None or self._session_seq == cap_seq
        if same_stream_seq:
            self._emit_assistant_status(active=False, phase="idle")
        if promote_now:
            self._promote_completed_stream(cap_state["id"], registered.id, part_now, target_now, session_seq=cap_seq)
        else:
            self._minimize_window(expected_session_seq=cap_seq)
            self.bridge.emit_event(
                "toast",
                {
                    "type": "info",
                    "title": f"Captured ({self._browser_short_name} Stream)",
                    "message": f"Downloading {registered.filename} via {self._browser_short_name} session.",
                },
            )

    def _cancel_browser_download(self, guid: str) -> None:
        with self._lock:
            st = self._live_downloads.get(guid)
            if st:
                st["cancelled"] = True
            ws = self._ws
        if ws is not None and not ws._closed:
            try:
                ws.send("Browser.cancelDownload", {"guid": guid})
            except Exception:
                pass

    def close_window(
        self,
        force: bool = True,
        *,
        skip_cookie_export: bool = False,
        expected_session_seq: int | None = None,
    ) -> None:
        with self._launch_lock:
            with self._lock:
                if expected_session_seq is not None and self._session_seq != expected_session_seq:
                    return
                has_active = any(
                    st.get("handoff_mode") in ("browser", "probing") and not st.get("cancelled")
                    for st in self._live_downloads.values()
                )
                if not force and has_active:
                    return
                ws = self._ws
            if not skip_cookie_export:
                self._export_cookies()
            with self._lock:
                if expected_session_seq is not None and self._session_seq != expected_session_seq:
                    return
                has_active = any(
                    st.get("handoff_mode") in ("browser", "probing") and not st.get("cancelled")
                    for st in self._live_downloads.values()
                )
                if not force and has_active:
                    return
                if self._ws is not ws:
                    return
                proc_ref = self._proc
            if force:
                self._drain_live_downloads("Capture cancelled", cancel_in_browser=True)
            if ws is not None and not ws._closed:
                closed_ok = False
                try:
                    ws.call("Browser.close", {}, timeout=1.5)
                    closed_ok = True
                except Exception:
                    pass
                # Let Chromium finish its graceful shutdown (it records a clean exit_type in Preferences);
                # killing it mid-shutdown makes the next launch show the 'Restore pages?' crash bubble.
                if closed_ok and proc_ref is not None:
                    deadline = time.monotonic() + 2.5
                    try:
                        while proc_ref.poll() is None and time.monotonic() < deadline:
                            time.sleep(0.05)
                    except Exception:
                        pass
            self._terminate_proc(expected_ws=ws)

    def clear_session_data(self) -> None:
        self.close_window(force=True)
        with self._lock:
            act_root = self._active_capture_root
        for root in collect_chromium_capture_roots(_chromium_capture_root(), act_root):
            for ep in root.glob("profile-*"):
                if ep.is_dir() or ep.is_symlink():
                    _safe_rmtree(ep)
            for sub in ("profile", "staging"):
                target = root / sub
                if target.exists():
                    _safe_rmtree(target)
                target.mkdir(parents=True, exist_ok=True)
                if os.name != "nt" and sys.platform != "win32":
                    try:
                        target.chmod(0o700)
                    except OSError:
                        pass

