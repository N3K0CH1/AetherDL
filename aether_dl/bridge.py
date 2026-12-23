# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Portions contributed by flychscake under the MIT License — see LICENSE and NOTICE.
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply to N3K0CH1's work — see NOTICE.

"""RPC bridge between desktop WebView frontend (WebKitGTK 6.0 / Edge WebView2) and Python download backend."""

from __future__ import annotations

import base64
import json
import os
import shutil
import sys
import threading
import time
import webbrowser
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable
from urllib.parse import urlparse

try:
    from gi.repository import GLib

    _HAS_GLIB = True
except Exception:  # pragma: no cover - Windows / environments without PyGObject
    _HAS_GLIB = False

    class _GLibFallback:
        idle_add = staticmethod(lambda fn, *a: (fn(*a), 0)[1])

    GLib = _GLibFallback  # type: ignore[assignment]

from . import APP_LICENSE, APP_NAME, APP_VERSION, COPYRIGHT, DEVELOPER, TAGLINE
from . import platform_utils as _platform_utils
from .bridge_pkg import (
    QUALITY_LABELS,
    BridgeCaptureMixin,
    BridgeGrabberMixin,
    BridgeProxyMixin,
    _rpc_action,
    _validate_bounded_link_text,
    collect_rpc_actions,
)
from .cookies import installed_browsers, prepare as prepare_cookies
from .database import Database
from .debrid import invalidate_domain_cache, is_debrid_cdn_url, is_debrid_only_host, test_account as test_debrid_account
from .downloader import DownloadManager
from .fs_io import _win_long_fs_path
from .link_analyzer import (
    analyze_url,
    classify_host_speed,
    extract_urls,
    get_engine_status,
    replace_media_ext,
    resolve_grabbed_media_selection,
    unwrap_static_redirects,
)
from .models import AppSettings, DownloadItem, GrabbedItem, _sanitize_route_label
from .net_utils import callable_accepts_kwarg, sanitize_filename
from .platform_utils import open_external_url, open_path
from .proxy_manager import (
    DUAL_STACK_DIRECT_IDS,
    NoHealthyProxyError,
    ProxyManager,
    RouteSpec,
    _acquire_socks_http_relay,
    base_proxy_id,
    redact_proxy_secrets,
)
from .quotas import host_key_from_url, is_ip_scoped_quota_host
from .torrent_engine import analyze_torrent_source, detect_torrent_engines
from .updater import check_package_updates, get_installed_versions, update_packages
from .web_capture import detect_capture_browsers, mark_preintercept_bypass
from .window_common import (
    MAX_TEXT_IMPORT_BYTES,
    MAX_TORRENT_IMPORT_BYTES,
    UNSUPPORTED_IMPORT_BINARY_EXTS as _UNSUPPORTED_IMPORT_BINARY_EXTS,
    decode_bounded_torrent_b64,
    decode_imported_link_bytes as _decode_imported_link_bytes,
)

if TYPE_CHECKING:
    from .app_window import AetherWindow


def _decode_bounded_torrent_b64(b64_raw: str) -> bytes:
    """Decode bounded `.torrent` base64 using `bridge.base64.b64decode`."""
    return decode_bounded_torrent_b64(b64_raw, b64decode_fn=base64.b64decode)


def reveal_in_file_manager(path: str | Path) -> bool:
    """Highlight `path` (file or item subfolder) in the user's file manager, falling back to `reveal_in_folder`."""
    fn = getattr(_platform_utils, "reveal_in_file_manager", None) or getattr(
        _platform_utils, "reveal_in_folder", None
    )
    if callable(fn):
        try:
            is_dir = os.path.isdir(_win_long_fs_path(Path(path)))
        except OSError:
            is_dir = False
        if is_dir and callable_accepts_kwarg(fn, "select_dir"):
            return bool(fn(path, select_dir=True))
        return bool(fn(path))
    return False


class Bridge(BridgeProxyMixin, BridgeGrabberMixin, BridgeCaptureMixin):
    """Dispatches frontend actions and pushes live events back to WebKit."""

    _RPC_ACTIONS: dict[str, Any] = {}

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        cls._RPC_ACTIONS = collect_rpc_actions(cls)

    def __init__(
        self,
        window: "AetherWindow",
        db: Database,
        downloader: DownloadManager,
        settings: AppSettings,
    ) -> None:
        self.window = window
        self.db = db
        self.downloader = downloader
        self.settings = settings

        self._grab_lock = threading.RLock()
        self._dl_emit_lock = threading.Lock()
        self._settings_lock = threading.Lock()
        self._proxy_mgr_lock = threading.Lock()
        self._proxy_discover_lock = threading.Lock()
        self._capture_rot_lock = threading.Lock()
        self._lazy_proxy_mgr: ProxyManager | None = None
        meta_fn = getattr(self.db, "get_meta_flag", None)
        self._proxy_mode_explicitly_saved = bool(
            (callable(meta_fn) and meta_fn("proxy_mode_user_set"))
            or str(getattr(settings, "proxy_mode", "off") or "off").strip().lower() != "off"
        )
        self._capture_rot_state: dict[str, tuple[set[str], int]] = {}
        self._capture_cooled_routes: dict[str, set[str]] = {}
        self._grabbed: list[GrabbedItem] = []
        self._grab_generation = 0
        self._analyzing_count = 0
        self._analyzing_by_gen: dict[int, int] = {}
        self._grab_emit_timer: threading.Timer | None = None
        self._proxy_emit_lock = threading.Lock()
        self._proxy_emit_timer: threading.Timer | None = None
        self._shutting_down = False
        self._analyzer_pool = ThreadPoolExecutor(max_workers=8, thread_name_prefix="aether-grab")

        self.downloader.set_callbacks(
            on_update=self._emit_downloads_update,
            on_notify=self.window.send_notification,
            on_toast=lambda title, msg, kind="warning": self.emit_event("toast", {"type": kind, "title": title, "message": msg}),
            on_password_detected=lambda info: self.emit_event("archive_password_detected", info),
            on_archive_passwords_changed=self._persist_archive_password,
        )
        dl_pm_init = getattr(self.downloader, "proxies", None)
        if dl_pm_init is not None and callable(getattr(dl_pm_init, "set_on_change", None)):
            try:
                dl_pm_init.set_on_change(self._schedule_proxies_updated)
            except Exception:
                pass

        # Out-of-the-box non-blocking local VPN/SOCKS5 & OS proxy discovery on real app launches
        if (
            self.window is not None
            and not hasattr(self.window, "_mock_name")
            and isinstance(self.db, Database)
            and bool(getattr(self.settings, "auto_discover_local_proxies", True))
            and os.environ.get("AETHER_DISABLE_STARTUP_PROXY_SCAN") != "1"
        ):
            threading.Thread(
                target=self._startup_local_proxy_scan_safe,
                name="aether-startup-proxy-scan",
                daemon=True,
            ).start()

    def _persist_archive_password(self, pw: str) -> None:
        """Append a newly learned archive password under `_settings_lock` so it never races `_rpc_update_settings`."""
        clean_pw = str(pw or "")
        if not clean_pw:
            return
        with self._settings_lock:
            cur = list(getattr(self.settings, "archive_passwords", []) or [])
            if clean_pw in cur:
                return
            cur.append(clean_pw)
            self.settings.archive_passwords = cur
            win_s = getattr(self.window, "settings", None)
            if win_s is not None and win_s is not self.settings:
                try:
                    win_s.archive_passwords = list(cur)
                except Exception:
                    pass
            self.db.save_settings(self.settings)
            self.downloader.update_settings(self.settings)

    def _emit_downloads_update(self, _snap: dict[str, Any] | None = None) -> None:
        with self._dl_emit_lock:
            payload = self.downloader.get_snapshot()
            self.emit_event("downloads_updated", {**payload, **self._get_disk_usage()})

    _emit_downloads_update._fetches_live_snapshot = True  # type: ignore[attr-defined]

    def _invalidate_disk_usage_cache(self) -> None:
        self._disk_usage_cache_ts = 0.0

    def _get_disk_usage(self, *, force: bool = False) -> dict[str, int]:
        now = time.monotonic()
        cached_dir = getattr(self, "_disk_usage_cache_dir", "")
        cur_dir = str(self.settings.download_dir or "")
        cached_val = getattr(self, "_disk_usage_cache_val", None)
        cached_ts = float(getattr(self, "_disk_usage_cache_ts", 0.0))
        if not force and cached_val is not None and cached_dir == cur_dir and (now - cached_ts) < 2.0:
            return dict(cached_val)
        path = Path(cur_dir)
        while not path.exists() and path.parent != path:
            path = path.parent
        try:
            usage = shutil.disk_usage(str(path))
            res = {
                "disk_free_bytes": int(usage.free),
                "disk_total_bytes": int(usage.total),
            }
        except OSError:
            res = {"disk_free_bytes": 0, "disk_total_bytes": 0}
        self._disk_usage_cache_dir = cur_dir
        self._disk_usage_cache_val = res
        self._disk_usage_cache_ts = now
        return dict(res)

    def _run_on_ui(self, fn: Callable[[], Any]) -> None:
        """Schedule `fn` on the UI main thread across WinWindow, GTK4 GLib, and headless environments."""
        if GLib is not None and hasattr(getattr(GLib, "idle_add", None), "_mock_name"):
            GLib.idle_add(lambda: (fn(), False)[1])
            return
        win_dispatch = getattr(self.window, "run_on_main_thread", None)
        if callable(win_dispatch) and not (
            hasattr(win_dispatch, "_mock_name") and getattr(win_dispatch, "side_effect", None) is None
        ):
            win_dispatch(fn)
            return
        if _HAS_GLIB and GLib is not None:
            GLib.idle_add(lambda: (fn(), False)[1])
            return
        fn()

    def emit_event(self, event_name: str, payload: Any) -> None:
        """Send an asynchronous event to the frontend on the UI main thread."""
        if getattr(self, "_shutting_down", False):
            return
        serialized = json.dumps(payload, ensure_ascii=False)
        js = (
            f"window.AetherBridge && window.AetherBridge.onEvent("
            f"{json.dumps(event_name)}, {serialized});"
        )
        self._run_on_ui(lambda: self.window.eval_js(js))

    def _reply(self, req_id: str | None, ok: bool, data: Any = None, error: str | None = None) -> None:
        if not req_id or getattr(self, "_shutting_down", False):
            return
        js = (
            f"window.AetherBridge && window.AetherBridge.onResponse("
            f"{json.dumps(req_id)}, {json.dumps(ok)}, {json.dumps(data)}, {json.dumps(error)});"
        )
        self._run_on_ui(lambda: self.window.eval_js(js))

    def shutdown(self) -> None:
        """Stop accepting new UI events and shut down background link analysis workers."""
        self._shutting_down = True
        with self._grab_lock:
            if self._grab_emit_timer is not None:
                self._grab_emit_timer.cancel()
                self._grab_emit_timer = None
        pe_lock = getattr(self, "_proxy_emit_lock", None)
        if pe_lock is not None:
            with pe_lock:
                if getattr(self, "_proxy_emit_timer", None) is not None:
                    self._proxy_emit_timer.cancel()
                    self._proxy_emit_timer = None
        lazy_pm: ProxyManager | None = None
        lock = getattr(self, "_proxy_mgr_lock", None)
        if lock is not None:
            with lock:
                lazy_pm = self._lazy_proxy_mgr
                self._lazy_proxy_mgr = None
        if lazy_pm is not None:
            try:
                lazy_pm.shutdown()
            except Exception:
                pass
        try:
            self._analyzer_pool.shutdown(wait=False, cancel_futures=True)
        except Exception:
            pass

    def handle_message(self, raw_json: str) -> None:
        """Parse and execute a JSON message sent from JS."""
        req_id: str | None = None
        if getattr(self, "_shutting_down", False):
            return
        try:
            msg = json.loads(raw_json)
            req_id = msg.get("reqId")
            action = str(msg.get("action") or "")
            payload = msg.get("payload") or {}
        except Exception as exc:
            self._reply(req_id, False, error=f"Malformed bridge message: {exc}")
            return

        # Actions that must interact with GTK dialogs or clipboard on main thread
        if action == "pick_folder":
            initial = str(payload.get("initial") or self.settings.download_dir)
            self.window.pick_folder(
                initial,
                lambda path: self._reply(req_id, True, {"path": path}),
            )
            return

        if action == "pick_cookies_file":
            if hasattr(self.window, "pick_cookies_file"):
                self.window.pick_cookies_file(lambda path: self._reply(req_id, True, {"path": path}))
            elif hasattr(self.window, "pick_file"):
                self.window.pick_file(
                    "Select cookies.txt",
                    ["*.txt", "*.cookies"],
                    lambda path, *_rest: self._reply(req_id, True, {"path": path}),
                )
            else:
                self._reply(req_id, True, {"path": None})
            return

        if action == "import_link_file":
            def _on_imported(content: str | None, fname: str | None = None) -> None:
                threading.Thread(
                    target=self._handle_imported_file,
                    args=(req_id, content, fname),
                    name="aether-import",
                    daemon=True,
                ).start()

            if hasattr(self.window, "pick_text_file"):
                self.window.pick_text_file(_on_imported)
            elif hasattr(self.window, "pick_file"):
                self.window.pick_file(
                    "Import Link List or Torrent (.txt / .torrent)",
                    ["*.txt", "*.urls", "*.list", "*.torrent"],
                    _on_imported,
                )
            else:
                self._reply(req_id, True, {"count": 0, "cancelled": True})
            return

        if action == "paste_and_grab":
            instant = bool(payload.get("instant", False))
            self.window.read_clipboard_text(
                lambda text, inst=instant: threading.Thread(
                    target=self._handle_paste_and_grab,
                    args=(req_id, text, inst),
                    name="aether-paste-grab",
                    daemon=True,
                ).start()
            )
            return

        if action == "copy_text":
            self.window.copy_to_clipboard(str(payload.get("text") or ""))
            self._reply(req_id, True, {"copied": True})
            return

        if action == "capture_open_url":
            self._handle_capture_open_url(req_id, payload)
            return

        if action == "capture_clear_session":
            if hasattr(self.window, "clear_capture_session"):
                self._run_on_ui(
                    lambda: self.window.clear_capture_session(
                        callback=lambda: self._reply(req_id, True, {"cleared": True})
                    )
                )
            else:
                self._reply(req_id, True, {"cleared": True})
            return

        if action == "capture_reveal_browser":
            cap_mgr = getattr(self.window, "capture_manager", None)
            if cap_mgr is not None and hasattr(cap_mgr, "reveal_active_browser"):
                self._run_on_ui(lambda: cap_mgr.reveal_active_browser())
                self._reply(req_id, True, {"revealed": True})
            else:
                self._reply(req_id, True, {"revealed": False})
            return

        if action == "capture_cancel_session":
            rot_lock = getattr(self, "_capture_rot_lock", None)
            if rot_lock is not None:
                with rot_lock:
                    self._capture_rot_state.clear()
                    self._capture_cooled_routes.clear()
            cap_mgr = getattr(self.window, "capture_manager", None)
            if cap_mgr is not None and hasattr(cap_mgr, "cancel_active_session"):
                self._run_on_ui(lambda: cap_mgr.cancel_active_session())
                self._reply(req_id, True, {"cancelled": True})
            else:
                self._reply(req_id, True, {"cancelled": False})
            return

        if action == "quit_app" or action == "window_close":
            self._reply(req_id, True, {})
            close_fn = getattr(self.window, "window_close", None) or getattr(self.window, "close", None)
            if callable(close_fn):
                self._run_on_ui(close_fn)
            return

        if action == "restart_app":
            self._reply(req_id, True, {"restarting": True})
            if hasattr(self.window, "restart_app"):
                self._run_on_ui(self.window.restart_app)
            else:
                close_fn = getattr(self.window, "window_close", None) or getattr(self.window, "close", None)
                if callable(close_fn):
                    self._run_on_ui(close_fn)
            return

        if action == "window_minimize":
            min_fn = getattr(self.window, "window_minimize", None) or getattr(self.window, "minimize", None)
            if callable(min_fn):
                self._run_on_ui(min_fn)
            self._reply(req_id, True, {})
            return

        if action == "window_toggle_maximize":
            max_fn = getattr(self.window, "window_toggle_maximize", None) or getattr(
                self.window, "toggle_maximize", None
            )
            if callable(max_fn):
                self._run_on_ui(max_fn)
            self._reply(req_id, True, {})
            return

        if action == "window_begin_drag":
            drag_fn = getattr(self.window, "window_begin_drag", None) or getattr(self.window, "start_move", None)
            if callable(drag_fn):
                self._run_on_ui(drag_fn)
            self._reply(req_id, True, {})
            return

        if action == "window_begin_resize":
            edge = str(payload.get("edge") or "")
            resize_fn = getattr(self.window, "window_begin_resize", None) or getattr(self.window, "start_resize", None)
            if callable(resize_fn) and edge:
                self._run_on_ui(lambda e=edge: resize_fn(e))
            self._reply(req_id, True, {})
            return

        # Run remaining actions off the GTK main thread if needed, or directly when fast
        threading.Thread(
            target=self._dispatch_worker,
            args=(req_id, action, payload),
            daemon=True,
        ).start()

    def _dispatch_worker(self, req_id: str | None, action: str, payload: dict[str, Any]) -> None:
        try:
            if action == "init":
                self._build_init_payload(reply_req_id=req_id)
                return
            res = self._execute_action(action, payload)
            self._reply(req_id, True, res)
        except Exception as exc:
            self._reply(req_id, False, error=self._redact_bridge_error(str(exc)))

    def _build_init_payload(self, reply_req_id: str | None = None) -> dict[str, Any]:
        pref_bt = self.settings.torrent_engine
        pref_cap = self.settings.capture_browser

        def _probe_engines() -> tuple[dict[str, Any], dict[str, Any]]:
            bt = detect_torrent_engines(pref_bt)
            eng = get_engine_status(pref_bt, bt_info=bt)
            return bt, eng

        with ThreadPoolExecutor(max_workers=3, thread_name_prefix="aether-init") as init_pool:
            fut_eng = init_pool.submit(_probe_engines)
            fut_cap = init_pool.submit(detect_capture_browsers, pref_cap)
            fut_pkgs = init_pool.submit(get_installed_versions)
            bt_info, engines_info = fut_eng.result()
            capture_browsers = fut_cap.result()
            installed_pkgs = fut_pkgs.result()
        disk_usage = self._get_disk_usage()
        pm = self._proxy_mgr
        vlock = getattr(self.window, "_view_lock", None)

        def _assemble_and_reply() -> dict[str, Any]:
            pending_view = str(getattr(self.window, "_pending_view", "") or "")
            if hasattr(self.window, "_ui_initialized"):
                self.window._ui_initialized = True
            if pending_view and hasattr(self.window, "_pending_view"):
                self.window._pending_view = ""
            pending_toasts: list[dict[str, Any]] = []
            raw_toasts = getattr(self.window, "_pending_toasts", None)
            if isinstance(raw_toasts, list) and raw_toasts:
                pending_toasts = list(raw_toasts)
                raw_toasts.clear()
            with self._settings_lock:
                cur_settings = self.settings
                cur_settings_dict = cur_settings.to_dict()
            proxies_ui = pm.list_proxies(for_ui=True)
            proxy_summary = pm.get_summary(cur_settings)
            with self._grab_lock:
                grabbed = [g.to_dict(for_ui=True) for g in self._grabbed]
                analyzing = self._analyzing_count
                with self._dl_emit_lock:
                    snap = self.downloader.get_snapshot()
                    init_res = {
                        "app": {
                            "name": APP_NAME,
                            "version": APP_VERSION,
                            "developer": DEVELOPER,
                            "tagline": TAGLINE,
                            "license": APP_LICENSE,
                            "copyright": COPYRIGHT,
                            "platform": "windows" if sys.platform == "win32" else "linux",
                        },
                        "settings": cur_settings_dict,
                        "proxies": proxies_ui,
                        "proxy_summary": proxy_summary,
                        "grabbed": grabbed,
                        "analyzing_count": analyzing,
                        "engines": engines_info,
                        "torrent_engines": bt_info,
                        "capture_browsers": capture_browsers,
                        "installed_packages": installed_pkgs,
                        "maximized": bool(getattr(self.window, "_is_maximized", False)),
                        "fullscreen": bool(getattr(self.window, "_is_fullscreen", False)),
                        "tiled": bool(getattr(self.window, "_is_tiled", False)),
                        "initial_view": pending_view,
                        "initial_toasts": pending_toasts,
                        **disk_usage,
                        **snap,
                    }
                    if reply_req_id is not None:
                        self._reply(reply_req_id, True, init_res)
                return init_res

        if vlock is not None:
            with vlock:
                return _assemble_and_reply()
        return _assemble_and_reply()

    def _execute_action(self, action: str, payload: dict[str, Any]) -> Any:
        """Dispatch an RPC action in O(1) via the `@_rpc_action` handler registry while honoring MRO/patching."""
        handler = self._RPC_ACTIONS.get(action)
        if handler is None:
            raise ValueError(f"Unknown action: {action}")
        bound = getattr(self, getattr(handler, "__name__", ""), None)
        if callable(bound):
            return bound(payload)
        return handler(self, payload)

    @_rpc_action("init")
    def _rpc_init(self, payload: dict[str, Any]) -> Any:
        return self._build_init_payload(reply_req_id=None)

    @_rpc_action("download_pause")
    def _rpc_download_pause(self, payload: dict[str, Any]) -> Any:
        self.downloader.pause(str(payload.get("id") or ""))
        return {"ok": True}

    @_rpc_action("download_resume")
    def _rpc_download_resume(self, payload: dict[str, Any]) -> Any:
        self.downloader.resume(str(payload.get("id") or ""))
        return {"ok": True}

    @_rpc_action("download_retry")
    def _rpc_download_retry(self, payload: dict[str, Any]) -> Any:
        self.downloader.retry(str(payload.get("id") or ""))
        return {"ok": True}

    @_rpc_action("download_move_top")
    def _rpc_download_move_top(self, payload: dict[str, Any]) -> Any:
        self.downloader.move_to_top(str(payload.get("id") or ""))
        return {"ok": True}

    @_rpc_action("download_force_start")
    def _rpc_download_force_start(self, payload: dict[str, Any]) -> Any:
        self.downloader.force_start(str(payload.get("id") or ""))
        return {"ok": True}

    @_rpc_action("torrent_stop_seeding")
    def _rpc_torrent_stop_seeding(self, payload: dict[str, Any]) -> Any:
        self.downloader.stop_seeding(str(payload.get("id") or ""))
        return {"ok": True}

    @_rpc_action("download_compute_sha256")
    def _rpc_download_compute_sha256(self, payload: dict[str, Any]) -> Any:
        did = str(payload.get("id") or "")
        digest = self.downloader.compute_sha256(did)
        return {"id": did, "sha256": digest}

    @_rpc_action("download_redownload")
    def _rpc_download_redownload(self, payload: dict[str, Any]) -> Any:
        from .host_resolvers import is_file_host

        did = str(payload.get("id") or "")
        src = self.downloader.get_redownload_source(did)
        if not isinstance(src, dict):
            raise ValueError("Download item not found")
        orig_q = str(src.get("quality_label") or "")
        was_debrid_dl = orig_q == "Debrid Direct" or str(src.get("package_name") or "").startswith("Debrid (")
        debrid_active = self._debrid_provider_configured()
        is_debrid_dl = was_debrid_dl and debrid_active
        is_fhost = src["engine"] in ("http", "webkit") and is_file_host(src["url"])
        is_captured_cdn = (
            not is_debrid_dl
            and (src["engine"] == "webkit" or orig_q == "Captured" or orig_q.endswith("Stream"))
            and bool(src.get("url"))
            and src.get("url") != src.get("resolved_url")
        )
        should_reresolve = is_fhost or was_debrid_dl or is_captured_cdn
        if src["engine"] == "mega":
            orig_res = str(src.get("resolved_url") or "")
            resolved_url = orig_res if orig_res.startswith("mega-node://") else ""
        else:
            resolved_url = src["url"] if should_reresolve else (src.get("resolved_url") or src["url"])
        re_engine = "http" if src["engine"] == "webkit" else src["engine"]
        re_headers = {} if should_reresolve else dict(src.get("extra_headers") or {})
        re_pkg_name = str(src.get("package_name") or "")
        if was_debrid_dl and not debrid_active:
            re_q = "Direct"
            if re_pkg_name.startswith("Debrid ("):
                re_pkg_name = urlparse(src["url"]).hostname or "Downloads"
        elif is_fhost and not is_debrid_dl and (orig_q == "Captured" or orig_q.endswith("Stream")):
            re_q = "Direct"
        else:
            re_q = orig_q
        re_host_key = "" if is_debrid_dl else (str(src.get("host_key") or "") or host_key_from_url(src["url"]))
        new_dl = DownloadItem(
            url=src["url"],
            resolved_url=resolved_url,
            filename=src["filename"],
            package_name=re_pkg_name,
            save_dir=src["save_dir"] or self.settings.download_dir,
            engine=re_engine,
            format_id=src["format_id"],
            quality_label=re_q,
            category=src["category"],
            thumbnail=src.get("thumbnail", ""),
            total_bytes=int(src.get("total_bytes") or 0),
            supports_range=False if should_reresolve else bool(src.get("supports_range", False)),
            auto_extract=self.settings.auto_extract,
            bitrate_kbps=int(src.get("bitrate_kbps") or 0),
            is_live=bool(src.get("is_live", False)),
            live_from_start=bool(src.get("live_from_start", False)),
            container=str(src.get("container") or "auto"),
            codec=str(src.get("codec") or "auto"),
            ydl_format_spec=str(src.get("ydl_format_spec") or ""),
            extra_headers=re_headers,
            host_key=re_host_key,
            status="queued",
        )
        self.downloader.enqueue_items([new_dl])
        return {"id": new_dl.id}

    @_rpc_action("download_remove")
    def _rpc_download_remove(self, payload: dict[str, Any]) -> Any:
        self.downloader.remove(
            str(payload.get("id") or ""),
            delete_file=bool(payload.get("delete_file", False)),
        )
        return {"ok": True}

    @_rpc_action("download_start_all")
    def _rpc_download_start_all(self, payload: dict[str, Any]) -> Any:
        self.downloader.start_all()
        return {"ok": True}

    @_rpc_action("download_retry_failed")
    def _rpc_download_retry_failed(self, payload: dict[str, Any]) -> Any:
        count = self.downloader.retry_failed()
        return {"ok": True, "count": count}

    @_rpc_action("download_pause_all")
    def _rpc_download_pause_all(self, payload: dict[str, Any]) -> Any:
        self.downloader.pause_all()
        return {"ok": True}

    @_rpc_action("download_clear_completed")
    def _rpc_download_clear_completed(self, payload: dict[str, Any]) -> Any:
        self.downloader.clear_completed()
        return {"ok": True}

    @_rpc_action("download_set_archive_password")
    def _rpc_download_set_archive_password(self, payload: dict[str, Any]) -> Any:
        did = str(payload.get("id") or "")
        pw = str(payload.get("password") or "")
        save_to_list = bool(payload.get("save_to_list", True))
        extract_now = bool(payload.get("extract_now", False))
        res = self.downloader.set_archive_password(
            did, pw, save_to_list=save_to_list, extract_now=extract_now
        )
        if res.get("settings_updated"):
            clean_pw = pw.rstrip("\r\n")
            with self._settings_lock:
                cur_pws = list(getattr(self.settings, "archive_passwords", []) or [])
                dl_raw = getattr(getattr(self.downloader, "settings", None), "archive_passwords", None)
                dl_pws = [str(p) for p in dl_raw if isinstance(p, str)] if isinstance(dl_raw, list) else []
                merged_pws = list(cur_pws)
                candidates = [*dl_pws, *([clean_pw] if (save_to_list and clean_pw.strip()) else [])]
                for cand_pw in candidates:
                    if cand_pw and cand_pw not in merged_pws:
                        merged_pws.append(cand_pw)
                if merged_pws != cur_pws:
                    self.settings.archive_passwords = merged_pws
                    win_s = getattr(self.window, "settings", None)
                    if win_s is not None and win_s is not self.settings:
                        try:
                            win_s.archive_passwords = list(merged_pws)
                        except Exception:
                            pass
                    self.db.save_settings(self.settings)
                    self.downloader.update_settings(self.settings)
                settings_dict = self.settings.to_dict()
            self.emit_event(
                "settings_updated",
                {**settings_dict, **self._get_disk_usage()},
            )
        else:
            with self._settings_lock:
                settings_dict = self.settings.to_dict()
        return {**res, "settings": settings_dict}

    @_rpc_action("open_file")
    def _rpc_open_file(self, payload: dict[str, Any]) -> Any:
        raw_path = str(payload.get("path") or "").strip()
        dl_id = str(payload.get("id") or "").strip()
        find_fn = getattr(self.downloader, "find_item_dict_by_id_or_path", None)
        item_dict: dict[str, Any] | None = (
            find_fn(download_id=dl_id, default_dir=self.settings.download_dir)
            if (dl_id and callable(find_fn))
            else None
        )
        if not isinstance(item_dict, dict):
            item_dict = None
        item_fname = str((item_dict or {}).get("filename") or "")
        item_sdir = str((item_dict or {}).get("save_dir") or self.settings.download_dir)
        if not raw_path and item_fname:
            raw_path = str(Path(item_sdir) / item_fname)
        if not raw_path:
            raise FileNotFoundError("File not found: empty path")
        path = Path(raw_path)
        if not os.path.exists(_win_long_fs_path(path)) and path.suffix.lower() == ".torrent":
            stripped = path.with_suffix("")
            if os.path.exists(_win_long_fs_path(stripped)):
                path = stripped
        if not os.path.exists(_win_long_fs_path(path)) and item_fname:
            alt = Path(item_sdir) / item_fname
            if os.path.exists(_win_long_fs_path(alt)):
                path = alt
            elif alt.suffix.lower() == ".torrent" and os.path.exists(_win_long_fs_path(alt.with_suffix(""))):
                path = alt.with_suffix("")
        if os.path.exists(_win_long_fs_path(path)):
            if not open_path(path):
                raise RuntimeError("No application found to open this file")
            return {"ok": True}
        raise FileNotFoundError(f"File not found: {path}")

    @_rpc_action("open_folder")
    def _rpc_open_folder(self, payload: dict[str, Any]) -> Any:
        raw_path = str(payload.get("path") or "").strip()
        dl_id = str(payload.get("id") or "").strip()
        extra_fname = str(payload.get("filename") or "").strip()
        find_fn = getattr(self.downloader, "find_item_dict_by_id_or_path", None)
        item_dict = (
            find_fn(
                download_id=dl_id,
                raw_path=raw_path,
                default_dir=self.settings.download_dir,
            )
            if callable(find_fn)
            else None
        )
        if not isinstance(item_dict, dict):
            item_dict = None
        item_fname = str((item_dict or {}).get("filename") or "")
        item_sdir = str((item_dict or {}).get("save_dir") or self.settings.download_dir)
        want_extracted = bool(payload.get("extracted"))
        if want_extracted and item_dict is not None:
            ext_dir_s = str(item_dict.get("extracted_dir") or "").strip()
            if ext_dir_s:
                ext_p = Path(ext_dir_s)
                if os.path.exists(_win_long_fs_path(ext_p)):
                    if open_path(ext_p):
                        return {"ok": True}
                    raise RuntimeError("No file manager found to open extracted folder")
        if not raw_path and item_dict is not None:
            base_dir = Path(item_sdir)
            cand = base_dir / item_fname if item_fname else base_dir
            if (
                not os.path.exists(_win_long_fs_path(cand))
                and cand.suffix.lower() == ".torrent"
                and os.path.exists(_win_long_fs_path(cand.with_suffix("")))
            ):
                cand = cand.with_suffix("")
            raw_path = str(cand if os.path.exists(_win_long_fs_path(cand)) else base_dir)
        path = Path(raw_path or self.settings.download_dir)
        if (
            not os.path.exists(_win_long_fs_path(path))
            and path.suffix.lower() == ".torrent"
            and os.path.exists(_win_long_fs_path(path.with_suffix("")))
        ):
            path = path.with_suffix("")
        matched_item = False
        if extra_fname and os.path.isdir(_win_long_fs_path(path)):
            cand_f = path / extra_fname
            if os.path.exists(_win_long_fs_path(cand_f)):
                path = cand_f
                matched_item = True
            elif cand_f.suffix.lower() == ".torrent" and os.path.exists(_win_long_fs_path(cand_f.with_suffix(""))):
                path = cand_f.with_suffix("")
                matched_item = True
        if os.path.isfile(_win_long_fs_path(path)):
            if reveal_in_file_manager(path):
                return {"ok": True}
            if open_path(path.parent):
                return {"ok": True}
            raise RuntimeError("No file manager found to reveal this file")
        is_item_dir = False
        if os.path.isdir(_win_long_fs_path(path)):
            if matched_item:
                is_item_dir = True
            elif item_dict is not None:
                item_save_dir = Path(item_sdir)
                try:
                    is_item_dir = path.resolve() != item_save_dir.resolve()
                except OSError:
                    is_item_dir = path != item_save_dir
        if is_item_dir:
            if reveal_in_file_manager(path):
                return {"ok": True}
            if open_path(path.parent) or open_path(path):
                return {"ok": True}
            raise RuntimeError("No file manager found to reveal this folder")
        target = path if os.path.isdir(_win_long_fs_path(path)) else path.parent
        target_fs = _win_long_fs_path(target)
        if not os.path.exists(target_fs):
            os.makedirs(target_fs, exist_ok=True)
        if not open_path(target):
            raise RuntimeError("No file manager found to open this folder")
        return {"ok": True}

    @_rpc_action("update_settings")
    def _rpc_update_settings(self, payload: dict[str, Any]) -> Any:
        with self._settings_lock:
            prev_clip_mon = bool(self.settings.clipboard_monitor)
            prev_bt_pref = str(self.settings.torrent_engine or "auto")
            prev_cap_pref = str(self.settings.capture_browser or "auto")
            prev_debrid_prov = str(self.settings.debrid_provider or "none")
            prev_debrid_key = str(self.settings.debrid_api_key or "")
            prev_auto_discover = bool(getattr(self.settings, "auto_discover_local_proxies", True))
            prev_proxy_sig = (
                self.settings.proxy_mode,
                self.settings.proxy_bypass_debrid,
                self.settings.proxy_capture_affinity,
                self.settings.proxy_hosts_filter,
                self.settings.reconnect_enabled,
                self.settings.reconnect_command,
                self.settings.reconnect_wait_for_active,
                bool(getattr(self.settings, "dual_stack_failover", True)),
                prev_auto_discover,
            )
            merged = self.settings.to_dict()
            merged.update(payload)
            new_settings = AppSettings.from_dict(merged)
            if "proxy_mode" in payload:
                self._proxy_mode_explicitly_saved = True
                set_meta_fn = getattr(self.db, "set_meta_flag", None)
                if callable(set_meta_fn):
                    set_meta_fn("proxy_mode_user_set", True)
            theme_changed = new_settings.theme != self.settings.theme
            debrid_changed = (
                str(new_settings.debrid_provider or "none") != prev_debrid_prov
                or str(new_settings.debrid_api_key or "") != prev_debrid_key
            )
            auto_discover_changed = (
                bool(getattr(new_settings, "auto_discover_local_proxies", True)) != prev_auto_discover
            )
            proxy_settings_changed = (
                new_settings.proxy_mode,
                new_settings.proxy_bypass_debrid,
                new_settings.proxy_capture_affinity,
                new_settings.proxy_hosts_filter,
                new_settings.reconnect_enabled,
                new_settings.reconnect_command,
                new_settings.reconnect_wait_for_active,
                bool(getattr(new_settings, "dual_stack_failover", True)),
                bool(getattr(new_settings, "auto_discover_local_proxies", True)),
            ) != prev_proxy_sig or any(
                k in payload
                for k in (
                    "proxy_mode",
                    "proxy_bypass_debrid",
                    "proxy_capture_affinity",
                    "proxy_hosts_filter",
                    "dual_stack_failover",
                    "auto_discover_local_proxies",
                )
            )
            self.settings = new_settings
            if hasattr(self.window, "settings"):
                self.window.settings = new_settings
            self.db.save_settings(new_settings)
            self.downloader.update_settings(new_settings)
            if debrid_changed:
                invalidate_domain_cache()
            settings_dict = new_settings.to_dict()
            self.emit_event("settings_updated", {**settings_dict, **self._get_disk_usage()})
        if theme_changed and hasattr(self.window, "set_theme_bg"):
            self._run_on_ui(lambda: self.window.set_theme_bg(new_settings.theme))
        if new_settings.clipboard_monitor != prev_clip_mon and hasattr(self.window, "set_clipboard_monitor"):
            self._run_on_ui(lambda: self.window.set_clipboard_monitor(bool(new_settings.clipboard_monitor)))
        elif not prev_clip_mon and new_settings.clipboard_monitor and hasattr(self.window, "seed_clipboard_monitor"):
            self._run_on_ui(self.window.seed_clipboard_monitor)
        result_payload: dict[str, Any] = {
            "settings": settings_dict,
            **self._get_disk_usage(),
        }
        if auto_discover_changed:
            disc_res = self._run_local_proxy_discovery(notify_toast=False)
            result_payload["settings"] = self.settings.to_dict()
            result_payload["proxies"] = disc_res["proxies"]
            result_payload["proxy_summary"] = disc_res["summary"]
            if proxy_settings_changed and not (
                disc_res.get("added") or disc_res.get("removed") or disc_res.get("auto_promoted_mode")
            ):
                px_snap = self._emit_proxies_updated()
                result_payload["proxy_summary"] = px_snap["summary"]
                self._reconcile_all_proxy_routes()
        elif proxy_settings_changed:
            px_snap = self._emit_proxies_updated()
            result_payload["proxy_summary"] = px_snap["summary"]
            self._reconcile_all_proxy_routes()
        bt_changed = "torrent_engine" in payload or new_settings.torrent_engine != prev_bt_pref
        cap_changed = "capture_browser" in payload or new_settings.capture_browser != prev_cap_pref
        if bt_changed:
            bt_info = detect_torrent_engines(new_settings.torrent_engine)
            running_bt = getattr(getattr(self.downloader, "torrent_rpc", None), "engine_id", "")
            desired_bt = bt_info.get("active_engine") or ""
            if (
                new_settings.torrent_engine != prev_bt_pref
                and running_bt
                and desired_bt
                and running_bt != desired_bt
            ):
                bt_info["running_engine"] = running_bt
                self.emit_event(
                    "toast",
                    {
                        "type": "info",
                        "title": "BitTorrent Engine Switch Deferred",
                        "message": f"Will switch from {running_bt} to {desired_bt} once active torrents finish or pause.",
                    },
                )
            result_payload["torrent_engines"] = bt_info
            result_payload["engines"] = get_engine_status(new_settings.torrent_engine, bt_info=bt_info)
        if cap_changed:
            result_payload["capture_browsers"] = detect_capture_browsers(new_settings.capture_browser)
        return result_payload

    @_rpc_action("cookies_test")
    def _rpc_cookies_test(self, payload: dict[str, Any]) -> Any:
        res = prepare_cookies(
            str(payload.get("source") or self.settings.cookies_browser),
            str(payload.get("file") if payload.get("file") is not None else self.settings.cookies_file),
            force=True,
        )
        return {"ok": res.ok, "count": res.count, "message": res.message}

    @_rpc_action("cookies_browsers")
    def _rpc_cookies_browsers(self, payload: dict[str, Any]) -> Any:
        return {"browsers": installed_browsers()}

    @_rpc_action("quotas_get")
    def _rpc_quotas_get(self, payload: dict[str, Any]) -> Any:
        return self.downloader.quotas.get_snapshot()

    @_rpc_action("quotas_clear_cooldown")
    def _rpc_quotas_clear_cooldown(self, payload: dict[str, Any]) -> Any:
        host_key = str(payload.get("host_key") or "").strip().lower()
        route_id = payload.get("route_id")
        if host_key:
            if route_id is not None:
                try:
                    self.downloader.clear_host_cooldown(host_key, route_id=str(route_id))
                except TypeError:
                    self.downloader.clear_host_cooldown(host_key)
            else:
                self.downloader.clear_host_cooldown(host_key)
            self._emit_downloads_update()
        return self.downloader.quotas.get_snapshot()

    @_rpc_action("quotas_reset_usage")
    def _rpc_quotas_reset_usage(self, payload: dict[str, Any]) -> Any:
        host_key = str(payload.get("host_key") or "").strip().lower()
        if host_key:
            self.downloader.quotas.reset_usage(host_key)
            self._emit_downloads_update()
        return self.downloader.quotas.get_snapshot()

    @_rpc_action("open_external_url")
    def _rpc_open_external_url(self, payload: dict[str, Any]) -> Any:
        open_external_url(str(payload.get("url") or ""))
        return {"ok": True}

    @_rpc_action("get_legal_doc")
    def _rpc_get_legal_doc(self, payload: dict[str, Any]) -> Any:
        doc_name = str(payload.get("name") or "").strip().upper()
        if doc_name not in ("LICENSE", "NOTICE"):
            raise ValueError("Only LICENSE or NOTICE documents can be viewed")
        candidates = [Path(__file__).resolve().parent.parent / doc_name]
        meipass = str(getattr(sys, "_MEIPASS", "") or "").strip()
        if meipass:
            candidates.append(Path(meipass) / doc_name)
        candidates.append(Path(sys.executable).resolve().parent / doc_name)
        doc_path = next((c for c in candidates if c.is_file()), None)
        if doc_path is None:
            raise FileNotFoundError(f"{doc_name} file not found in installation directory")
        return {
            "name": doc_name,
            "content": doc_path.read_text(encoding="utf-8", errors="replace"),
        }

    @_rpc_action("get_engines")
    def _rpc_get_engines(self, payload: dict[str, Any]) -> Any:
        bt_info = detect_torrent_engines(self.settings.torrent_engine, force_refresh=True)
        return {
            "engines": get_engine_status(self.settings.torrent_engine, bt_info=bt_info),
            "torrent_engines": bt_info,
            "capture_browsers": detect_capture_browsers(self.settings.capture_browser),
        }

    @_rpc_action("check_updates")
    def _rpc_check_updates(self, payload: dict[str, Any]) -> Any:
        pypi_route, _ = self._select_pypi_route_and_pip_proxy(need_pip_proxy=False)
        res = (
            check_package_updates(proxy_url=pypi_route.proxy_url)
            if pypi_route.proxy_url
            else check_package_updates()
        )
        self.emit_event("updates_checked", res)
        return res

    @_rpc_action("update_packages")
    def _rpc_update_packages(self, payload: dict[str, Any]) -> Any:
        names = payload.get("names")
        if not isinstance(names, list):
            single = payload.get("name")
            names = [single] if single else []
        clean_names = [str(n) for n in names]
        pypi_route, pip_px = self._select_pypi_route_and_pip_proxy(need_pip_proxy=True)
        if pypi_route.proxy_url:
            res = update_packages(
                clean_names,
                proxy_url=pypi_route.proxy_url,
                pip_proxy_url=pip_px,
            )
        else:
            res = update_packages(clean_names)
        if isinstance(res, dict):
            if res.get("error"):
                res = {**res, "error": self._redact_bridge_error(str(res["error"]), extra_route=pypi_route)}
            if res.get("output_tail"):
                res = {**res, "output_tail": self._redact_bridge_error(str(res["output_tail"]), extra_route=pypi_route)}
        if isinstance(res.get("packages"), list):
            self.emit_event("updates_checked", res)
        if res.get("ok"):
            updated_list = ", ".join(res.get("updated_names") or [])
            restart_needed = bool(res.get("restart_recommended", True))
            toast_msg = (
                f"Updated {updated_list}. Restart AetherDL to load new versions."
                if restart_needed
                else f"{updated_list} is already up to date (no restart needed)."
            )
            self.emit_event(
                "toast",
                {
                    "type": "success",
                    "title": "Packages Updated" if restart_needed else "Packages Up to Date",
                    "message": toast_msg,
                },
            )
        else:
            self.emit_event(
                "toast",
                {
                    "type": "error",
                    "title": "Package Update Failed",
                    "message": str(res.get("error") or "pip update failed"),
                },
            )
        return res


_RPC_ACTIONS: dict[str, Any] = collect_rpc_actions(Bridge)
Bridge._RPC_ACTIONS = _RPC_ACTIONS

__all__ = [
    "APP_LICENSE",
    "APP_NAME",
    "APP_VERSION",
    "COPYRIGHT",
    "DEVELOPER",
    "TAGLINE",
    "GLib",
    "_HAS_GLIB",
    "webbrowser",
    "QUALITY_LABELS",
    "_RPC_ACTIONS",
    "_rpc_action",
    "_decode_bounded_torrent_b64",
    "_validate_bounded_link_text",
    "reveal_in_file_manager",
    "Bridge",
    "BridgeProxyMixin",
    "BridgeGrabberMixin",
    "BridgeCaptureMixin",
    "Database",
    "DownloadManager",
    "AppSettings",
    "DownloadItem",
    "GrabbedItem",
    "_sanitize_route_label",
    "installed_browsers",
    "prepare_cookies",
    "invalidate_domain_cache",
    "is_debrid_cdn_url",
    "is_debrid_only_host",
    "test_debrid_account",
    "analyze_url",
    "classify_host_speed",
    "extract_urls",
    "get_engine_status",
    "replace_media_ext",
    "resolve_grabbed_media_selection",
    "unwrap_static_redirects",
    "callable_accepts_kwarg",
    "sanitize_filename",
    "open_external_url",
    "open_path",
    "DUAL_STACK_DIRECT_IDS",
    "NoHealthyProxyError",
    "ProxyManager",
    "RouteSpec",
    "_acquire_socks_http_relay",
    "base_proxy_id",
    "redact_proxy_secrets",
    "host_key_from_url",
    "is_ip_scoped_quota_host",
    "analyze_torrent_source",
    "detect_torrent_engines",
    "check_package_updates",
    "get_installed_versions",
    "update_packages",
    "detect_capture_browsers",
    "mark_preintercept_bypass",
    "MAX_TEXT_IMPORT_BYTES",
    "MAX_TORRENT_IMPORT_BYTES",
    "_UNSUPPORTED_IMPORT_BINARY_EXTS",
    "decode_bounded_torrent_b64",
    "_decode_imported_link_bytes",
]
