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
from .cookies import installed_browsers, prepare as prepare_cookies
from .database import Database
from .debrid import invalidate_domain_cache, is_debrid_cdn_url, is_debrid_only_host, test_account as test_debrid_account
from .downloader import DownloadManager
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
            is_dir = Path(path).is_dir()
        except OSError:
            is_dir = False
        if is_dir and callable_accepts_kwarg(fn, "select_dir"):
            return bool(fn(path, select_dir=True))
        return bool(fn(path))
    return False


def _validate_bounded_link_text(raw_text: str) -> str:
    """Enforce the 16 MiB UTF-8 link-list payload limit across all bridge entry points."""
    if len(raw_text) > MAX_TEXT_IMPORT_BYTES or len(raw_text.encode("utf-8", errors="replace")) > MAX_TEXT_IMPORT_BYTES:
        raise ValueError("Link list exceeds 16 MB limit.")
    return raw_text


QUALITY_LABELS = {
    "best": "Best Quality",
    "2160p": "4K (2160p)",
    "1440p": "2K (1440p)",
    "1080p": "1080p HD",
    "720p": "720p HD",
    "480p": "SD (480p)",
    "360p": "360p",
    "240p": "240p",
    "144p": "144p",
    "audio_mp3": "MP3 320k",
    "audio_flac": "FLAC Lossless",
}


_RPC_ACTIONS: dict[str, Any] = {}


def _rpc_action(*names: str) -> Any:
    """Register a `Bridge` RPC action handler method in the O(1) `_RPC_ACTIONS` dispatch table."""

    def _decorator(fn: Any) -> Any:
        for action_name in names:
            _RPC_ACTIONS[action_name] = fn
        return fn

    return _decorator


class Bridge:
    """Dispatches frontend actions and pushes live events back to WebKit."""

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

    def _startup_local_proxy_scan_safe(self) -> None:
        try:
            if not getattr(self, "_shutting_down", False):
                self._run_local_proxy_discovery(notify_toast=False)
        except Exception:
            pass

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

    def _run_local_proxy_discovery(self, *, notify_toast: bool = False, force_scan: bool = False) -> dict[str, Any]:
        """Synchronize running local VPN/SOCKS5 listeners & OS proxies and auto-enable quota rotation when untouched."""
        disc_lock = getattr(self, "_proxy_discover_lock", None)
        cm = disc_lock if disc_lock is not None else threading.Lock()
        with cm:
            if getattr(self, "_shutting_down", False):
                return {"discovered": [], "added": 0, "removed": 0, "active_auto": 0, "auto_promoted_mode": False}
            pm = self._proxy_mgr
            with self._settings_lock:
                setting_enabled = bool(getattr(self.settings, "auto_discover_local_proxies", True))
            enabled = True if force_scan else setting_enabled
            res = pm.sync_auto_discovered_proxies(enabled=enabled)
            if not force_scan:
                with self._settings_lock:
                    still_enabled = bool(getattr(self.settings, "auto_discover_local_proxies", True))
                if enabled and not still_enabled:
                    enabled = False
                    res = pm.sync_auto_discovered_proxies(enabled=False)
            auto_promoted = False
            if enabled and int(res.get("active_auto") or 0) > 0:
                with self._settings_lock:
                    if (
                        (force_scan or bool(getattr(self.settings, "auto_discover_local_proxies", True)))
                        and not getattr(self, "_proxy_mode_explicitly_saved", False)
                        and str(getattr(self.settings, "proxy_mode", "off") or "off").strip().lower() == "off"
                    ):
                        promoted_obj = AppSettings.from_dict(
                            {**self.settings.to_dict(), "proxy_mode": "auto_rotate"}
                        )
                        self.settings = promoted_obj
                        if hasattr(self.window, "settings"):
                            self.window.settings = promoted_obj
                        self.db.save_settings(promoted_obj)
                        self.downloader.update_settings(promoted_obj)
                        settings_dict = promoted_obj.to_dict()
                        self.emit_event("settings_updated", {**settings_dict, **self._get_disk_usage()})
                        auto_promoted = True

            changed_pool = bool(res.get("added") or res.get("removed") or auto_promoted)
            if changed_pool or notify_toast:
                snap = self._emit_proxies_updated()
                if changed_pool:
                    self._reconcile_all_proxy_routes()
            else:
                snap = {
                    "proxies": pm.list_proxies(for_ui=True),
                    "summary": pm.get_summary(self.settings),
                }

            if notify_toast:
                found_list = res.get("discovered") or []
                if found_list:
                    labels = ", ".join(str(x.get("label") or f"{x.get('host')}:{x.get('port')}") for x in found_list[:3])
                    more = f" (+{len(found_list) - 3} more)" if len(found_list) > 3 else ""
                    self.emit_event(
                        "toast",
                        {
                            "type": "success",
                            "title": "Local Proxies Detected",
                            "message": f"Active local routes ready: {labels}{more}",
                        },
                    )
                else:
                    self.emit_event(
                        "toast",
                        {
                            "type": "info",
                            "title": "No Local Proxies Detected",
                            "message": "No running local VPN SOCKS5 listeners (Mullvad, Clash, v2rayN, WARP, Tor) or OS proxies found.",
                        },
                    )

            return {
                **res,
                "proxies": snap["proxies"],
                "summary": snap["summary"],
                "auto_promoted_mode": auto_promoted,
                "proxy_mode": str(getattr(self.settings, "proxy_mode", "off") or "off"),
            }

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

    @property
    def _proxy_mgr(self) -> ProxyManager:
        dl = getattr(self, "downloader", None)
        dl_pm = getattr(dl, "proxies", None) if dl is not None else None
        if isinstance(dl_pm, ProxyManager):
            return dl_pm
        db_obj = getattr(self, "db", None)
        if not isinstance(db_obj, Database) and dl_pm is not None:
            return dl_pm  # type: ignore[return-value]
        lock = getattr(self, "_proxy_mgr_lock", None)
        if lock is not None:
            with lock:
                dl_pm2 = getattr(dl, "proxies", None) if dl is not None else None
                if isinstance(dl_pm2, ProxyManager):
                    return dl_pm2
                if self._lazy_proxy_mgr is None:
                    self._lazy_proxy_mgr = ProxyManager(self.db, self.downloader.quotas)
                    self._lazy_proxy_mgr.set_on_change(self._schedule_proxies_updated)
                return self._lazy_proxy_mgr
        if getattr(self, "_lazy_proxy_mgr", None) is None:
            self._lazy_proxy_mgr = ProxyManager(self.db, self.downloader.quotas)
            self._lazy_proxy_mgr.set_on_change(self._schedule_proxies_updated)
        return self._lazy_proxy_mgr

    def _schedule_proxies_updated(self) -> None:
        """Debounced live proxy telemetry emission whenever worker failover/quarantine mutates pool health."""
        if getattr(self, "_shutting_down", False):
            return
        lock = getattr(self, "_proxy_emit_lock", None)
        if lock is None:
            return
        with lock:
            if getattr(self, "_proxy_emit_timer", None) is not None:
                return
            def _fire() -> None:
                with lock:
                    self._proxy_emit_timer = None
                if not getattr(self, "_shutting_down", False):
                    try:
                        self._emit_proxies_updated()
                    except Exception:
                        pass
            tm = threading.Timer(0.35, _fire)
            tm.daemon = True
            self._proxy_emit_timer = tm
            tm.start()

    @property
    def proxy_manager(self) -> ProxyManager:
        return self._proxy_mgr

    def _redact_bridge_error(self, text: str, *, extra_route: RouteSpec | None = None) -> str:
        if not text:
            return ""
        extra: list[str] = []
        if extra_route is not None and extra_route.password:
            extra.append(extra_route.password)
        deb_key = str(getattr(getattr(self, "settings", None), "debrid_api_key", "") or "").strip()
        if deb_key:
            extra.append(deb_key)
        db_obj = getattr(self, "db", None)
        if db_obj is not None and hasattr(db_obj, "list_proxies"):
            try:
                for p in db_obj.list_proxies():
                    pw = p.get("password") if isinstance(p, dict) else None
                    if pw:
                        extra.append(str(pw))
            except Exception:
                pass
        return redact_proxy_secrets(str(text), extra or None)

    def _emit_proxies_updated(self) -> dict[str, Any]:
        pm = self._proxy_mgr
        payload = {
            "proxies": pm.list_proxies(for_ui=True),
            "summary": pm.get_summary(self.settings),
        }
        self.emit_event("proxies_updated", payload)
        return payload

    def _debrid_provider_configured(self) -> bool:
        s = getattr(self, "settings", None)
        prov = str(getattr(s, "debrid_provider", "none") or "none").strip().lower()
        return prov != "none" and bool(str(getattr(s, "debrid_api_key", "") or "").strip())

    def _is_debrid_cdn_url(self, url: str) -> bool:
        # URL-based Debrid proxy bypass only applies when a Debrid account is actually configured
        return self._debrid_provider_configured() and is_debrid_cdn_url(url)

    def _select_capture_route(
        self,
        url: str,
        *,
        grabbed_id: str = "",
        replace_dl_id: str = "",
        exclude_routes: set[str] | None = None,
        preferred_route_id: str = "",
        reset_rotation_state: bool = False,
    ) -> tuple[RouteSpec, tuple[str, str, str] | None]:
        route = RouteSpec.direct()
        ep: tuple[str, str, str] | None = None
        cap_mode = str(getattr(self.settings, "proxy_mode", "off") or "off").strip().lower()
        affinity = bool(getattr(self.settings, "proxy_capture_affinity", True))
        # always_proxy must never open capture on the real IP; affinity only controls route pinning
        if cap_mode != "off" and (affinity or cap_mode == "always_proxy"):
            pref_id = str(preferred_route_id or "").strip() if affinity else ""
            if affinity and not pref_id and grabbed_id:
                with self._grab_lock:
                    mg = next((g for g in self._grabbed if g.id == grabbed_id), None)
                    if mg is not None and mg.route_id:
                        pref_id = mg.route_id
            if affinity and not pref_id and replace_dl_id:
                get_item_fn = getattr(self.downloader, "get_item_dict", None)
                md_dict = get_item_fn(replace_dl_id, for_ui=False) if callable(get_item_fn) else None
                if isinstance(md_dict, dict) and md_dict.get("route_id"):
                    pref_id = str(md_dict["route_id"])

            pm = self._proxy_mgr
            hk = host_key_from_url(url)
            cap_excluded = set(exclude_routes or ()) | set(DUAL_STACK_DIRECT_IDS)
            route = pm.select_route(
                self.settings,
                host_key=hk,
                url=url,
                is_debrid=self._is_debrid_cdn_url(url),
                exclude_routes=cap_excluded,
                preferred_route_id="" if pref_id in DUAL_STACK_DIRECT_IDS else pref_id,
                allow_dns_lookup=False,
            )
            if route.route_id in DUAL_STACK_DIRECT_IDS:
                route = RouteSpec.direct()
            if not route.is_direct and route.proxy_url:
                ep = pm.ensure_chromium_proxy_endpoint(route)

        if grabbed_id:
            stamp_changed = False
            new_label = "" if route.is_direct else _sanitize_route_label(route.label)
            with self._grab_lock:
                mg = next((g for g in self._grabbed if g.id == grabbed_id), None)
                if mg is not None and (mg.route_id != route.route_id or mg.route_label != new_label):
                    mg.route_id = route.route_id
                    mg.route_label = new_label
                    stamp_changed = True
            if stamp_changed:
                # Keep the LinkGrabber 'Via:' chip in sync with the route the capture browser actually uses
                self._emit_grabber()

        rot_key = grabbed_id or replace_dl_id or url
        if rot_key and reset_rotation_state:
            rot_lock = getattr(self, "_capture_rot_lock", None)
            if rot_lock is not None:
                with rot_lock:
                    if len(self._capture_rot_state) >= 128:
                        evicted_k = next(iter(self._capture_rot_state))
                        self._capture_rot_state.pop(evicted_k, None)
                        self._capture_cooled_routes.pop(evicted_k, None)
                    self._capture_rot_state[rot_key] = ({route.route_id}, 0)
                    self._capture_cooled_routes.pop(rot_key, None)

        return route, ep

    def _is_grabbed_debrid_item(self, g: GrabbedItem) -> bool:
        if g.status == "error":
            return self._is_debrid_cdn_url(g.resolved_url or "")
        return (
            g.speed_tier == "debrid"
            or g.package_name.startswith("Debrid (")
            or any(f.get("label") == "Debrid Direct" for f in (g.formats or []))
            or self._is_debrid_cdn_url(g.resolved_url or g.url)
        )

    def _select_pypi_route_and_pip_proxy(self, *, need_pip_proxy: bool = False) -> tuple[RouteSpec, str]:
        """Select the PyPI proxy route under always_proxy mode (failing closed on NoHealthyProxyError)."""
        mode = str(getattr(self.settings, "proxy_mode", "off") or "off").strip().lower()
        if mode != "always_proxy":
            return RouteSpec.direct(), ""
        pm = self._proxy_mgr
        route = pm.select_route(
            self.settings,
            host_key="pypi",
            url="https://pypi.org/simple/",
        )
        if route.is_direct or not route.proxy_url or not need_pip_proxy:
            return route, ""
        scheme = (route.scheme or urlparse(route.proxy_url).scheme or "").strip().lower()
        if scheme in ("socks5", "socks5h"):
            host = route.host or (urlparse(route.proxy_url).hostname or "")
            port = int(route.port or urlparse(route.proxy_url).port or 0)
            relay = _acquire_socks_http_relay(
                socks_host=host,
                socks_port=port,
                username=route.username or "",
                password=route.password or "",
                remote_dns=(scheme != "socks5"),
                registry=getattr(pm, "_relays", None),
                lock=getattr(pm, "_relay_lock", None),
            )
            return route, relay.proxy_url
        return route, route.proxy_url

    def _reconcile_grabbed_routes(self) -> int:
        """Reconcile proxy route pins on staged LinkGrabber items after proxy pool or settings changes.

        - Clears stale pins when `proxy_bypass_debrid` is enabled on Debrid items, on non-HTTP/MEGA/ytdlp
          engines (`torrent`/`ftp`/`data`), or when a proxy is removed/disabled/quarantined/filtered out.
        - Under `always_proxy`, re-selects a live proxy when an item's pinned proxy is gone or when a
          proxy-capable item currently has `route_id == "direct"` (falling back to `"direct"` on
          `NoHealthyProxyError`).
        - Refreshes renamed proxy labels and emits `grabber_updated` on any change.
        """
        mode = str(getattr(self.settings, "proxy_mode", "off") or "off").strip().lower()
        hosts_filter = str(getattr(self.settings, "proxy_hosts_filter", "") or "")
        bypass_debrid = bool(getattr(self.settings, "proxy_bypass_debrid", True))
        pm = self._proxy_mgr
        live_labels: dict[str, str] = {}
        if mode in ("auto_rotate", "always_proxy"):
            try:
                rows = pm.list_proxies(for_ui=True)
                for p in rows:
                    if (
                        isinstance(p, dict)
                        and p.get("id")
                        and bool(p.get("healthy", p.get("enabled", True)))
                    ):
                        live_labels[str(p["id"])] = str(p.get("label") or "")
            except Exception:
                return 0

        with self._grab_lock:
            snapshots = [
                (
                    g.id,
                    g.url,
                    g.engine,
                    g.host_key,
                    str(getattr(g, "route_id", "") or "direct").strip() or "direct",
                    str(getattr(g, "route_label", "") or ""),
                    self._is_grabbed_debrid_item(g),
                )
                for g in self._grabbed
            ]

        desired: dict[str, tuple[str, str, str]] = {}
        for gid, gurl, geng, ghk, rid, rlbl, is_deb in snapshots:
            if geng in ("torrent", "ftp", "data") or (is_deb and bypass_debrid):
                desired[gid] = (rid, "direct", "")
                continue
            hk = (ghk or host_key_from_url(gurl) or "").strip().lower()
            if rid != "direct":
                pid = base_proxy_id(rid)
                keep = mode in ("auto_rotate", "always_proxy") and pid in live_labels
                if keep and not ProxyManager._matches_hosts_filter(hosts_filter, hk, gurl):
                    keep = False
                if keep and mode == "auto_rotate" and not is_ip_scoped_quota_host(hk, gurl):
                    keep = False
                if keep:
                    fresh = _sanitize_route_label(redact_proxy_secrets(live_labels[pid]))
                    desired[gid] = (rid, rid, fresh or rlbl)
                    continue
                if mode in ("auto_rotate", "always_proxy"):
                    try:
                        rt = pm.select_route(
                            self.settings, host_key=hk, url=gurl, is_debrid=is_deb, allow_dns_lookup=False
                        )
                    except NoHealthyProxyError:
                        rt = RouteSpec.direct()
                    new_lbl = "" if rt.route_id == "direct" else _sanitize_route_label(rt.label)
                    desired[gid] = (rid, rt.route_id, new_lbl)
                elif (
                    bool(getattr(self.settings, "dual_stack_failover", True))
                    and hk
                    and is_ip_scoped_quota_host(hk, gurl)
                    and self.downloader.quotas.get_active_cooldown(hk, "direct") > time.time()
                ):
                    try:
                        rt = pm.select_route(
                            self.settings, host_key=hk, url=gurl, is_debrid=is_deb, allow_dns_lookup=False
                        )
                    except NoHealthyProxyError:
                        rt = RouteSpec.direct()
                    new_lbl = "" if rt.route_id == "direct" else _sanitize_route_label(rt.label)
                    desired[gid] = (rid, rt.route_id, new_lbl)
                else:
                    desired[gid] = (rid, "direct", "")
            else:
                if mode in ("auto_rotate", "always_proxy"):
                    try:
                        rt = pm.select_route(
                            self.settings, host_key=hk, url=gurl, is_debrid=is_deb, allow_dns_lookup=False
                        )
                    except NoHealthyProxyError:
                        rt = RouteSpec.direct()
                    new_lbl = "" if rt.route_id == "direct" else _sanitize_route_label(rt.label)
                    desired[gid] = (rid, rt.route_id, new_lbl)
                elif (
                    bool(getattr(self.settings, "dual_stack_failover", True))
                    and hk
                    and is_ip_scoped_quota_host(hk, gurl)
                    and self.downloader.quotas.get_active_cooldown(hk, "direct") > time.time()
                ):
                    try:
                        rt = pm.select_route(
                            self.settings, host_key=hk, url=gurl, is_debrid=is_deb, allow_dns_lookup=False
                        )
                    except NoHealthyProxyError:
                        rt = RouteSpec.direct()
                    new_lbl = "" if rt.route_id == "direct" else _sanitize_route_label(rt.label)
                    desired[gid] = (rid, rt.route_id, new_lbl)
                else:
                    desired[gid] = (rid, "direct", "")

        changed = 0
        with self._grab_lock:
            for g in self._grabbed:
                plan = desired.get(g.id)
                if plan is None:
                    continue
                orig_rid, target_rid, target_lbl = plan
                cur_rid = str(getattr(g, "route_id", "") or "direct").strip() or "direct"
                if cur_rid != orig_rid:
                    continue
                if g.route_id != target_rid or g.route_label != target_lbl:
                    g.route_id = target_rid
                    g.route_label = target_lbl
                    changed += 1
        if changed:
            self._emit_grabber()
        return changed

    def _reconcile_all_proxy_routes(self) -> None:
        """Reconcile both LinkGrabber staged items and DownloadManager items/quotas on proxy changes."""
        invalidate_domain_cache()
        self._reconcile_grabbed_routes()
        reconcile_dl = getattr(self.downloader, "reconcile_proxy_routes", None)
        if callable(reconcile_dl):
            try:
                reconcile_dl()
            except Exception:
                pass
        self._emit_downloads_update()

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
            # Window is tearing down (close / in-app restart): never touch the closed DB or stopped engines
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
            cap_url = str(payload.get("url") or "").strip()
            if not cap_url:
                self._reply(req_id, False, error="No URL specified for capture browser")
                return
            try:
                cap_parsed = urlparse(cap_url)
            except ValueError:
                cap_parsed = None
            if cap_parsed is None or cap_parsed.scheme.lower() not in ("http", "https") or not cap_parsed.netloc:
                self._reply(req_id, False, error="Capture browser only accepts http:// or https:// URLs")
                return
            from .web_capture import should_use_hidden_first

            hidden_req = bool(payload.get("hidden_first", False))
            err_hint = str(payload.get("error") or "")
            grabbed_id = str(payload.get("grabbed_id") or "")
            replace_dl_id = str(payload.get("download_id") or "")
            skip_preintercept = bool(payload.get("skip_preintercept", False))
            if not err_hint and grabbed_id:
                with self._grab_lock:
                    match_g = next((g for g in self._grabbed if g.id == grabbed_id), None)
                    if match_g and match_g.error:
                        err_hint = match_g.error
            matched_resolved_url = ""
            if replace_dl_id:
                get_item_fn = getattr(self.downloader, "get_item_dict", None)
                match_d = get_item_fn(replace_dl_id, for_ui=False) if callable(get_item_fn) else None
                if isinstance(match_d, dict):
                    if not err_hint and match_d.get("error"):
                        err_hint = str(match_d["error"])
                    if match_d.get("quality_label") == "Captured":
                        skip_preintercept = True
                        matched_resolved_url = str(match_d.get("resolved_url") or "")
            use_hidden = hidden_req and should_use_hidden_first(cap_url, err_hint)
            unwrap_flag = bool(payload.get("unwrap_mode", False))
            has_open_win = hasattr(self.window, "open_capture_window")
            has_cap_mgr = getattr(self.window, "capture_manager", None) is not None
            if not has_open_win and not has_cap_mgr:
                self._reply(req_id, False, error="Capture browser is unavailable in this environment.")
                return
            try:
                route_spec, chromium_ep = self._select_capture_route(
                    cap_url,
                    grabbed_id=grabbed_id,
                    replace_dl_id=replace_dl_id,
                    reset_rotation_state=True,
                )
            except NoHealthyProxyError as exc:
                self._reply(req_id, False, error=self._redact_bridge_error(str(exc)))
                return
            except Exception as exc:
                self._reply(req_id, False, error=self._redact_bridge_error(str(exc)))
                return
            cur_cap_mode = str(getattr(self.settings, "proxy_mode", "off") or "off").strip().lower()
            if has_open_win:
                open_fn_check = self.window.open_capture_window
                if not callable_accepts_kwarg(open_fn_check, "route_spec") and (
                    not route_spec.is_direct or cur_cap_mode == "always_proxy"
                ):
                    err_msg = "Capture window cannot honor the selected proxy route; refusing direct launch."
                    self.emit_event(
                        "toast",
                        {
                            "type": "error",
                            "title": "Capture Proxy Error",
                            "message": err_msg,
                        },
                    )
                    self._reply(req_id, False, error=err_msg)
                    return
            if skip_preintercept:
                if matched_resolved_url:
                    mark_preintercept_bypass(matched_resolved_url, exact=True)
                elif payload.get("skip_preintercept"):
                    mark_preintercept_bypass(cap_url, exact=True)
            eff_save = str(payload.get("save_dir") or self.settings.download_dir)

            def _open_cap() -> bool:
                if has_open_win:
                    open_fn = self.window.open_capture_window
                    cap_kw: dict[str, Any] = {
                        "save_dir": eff_save,
                        "grabbed_id": grabbed_id,
                        "replace_download_id": replace_dl_id,
                        "hidden_first": use_hidden,
                        "unwrap_mode": unwrap_flag,
                        "skip_preintercept": skip_preintercept,
                    }
                    if callable_accepts_kwarg(open_fn, "route_spec"):
                        cap_kw["route_spec"] = route_spec
                    if callable_accepts_kwarg(open_fn, "chromium_proxy_endpoint"):
                        cap_kw["chromium_proxy_endpoint"] = chromium_ep
                    open_fn(cap_url, **cap_kw)
                elif has_cap_mgr:
                    self.window.capture_manager.open_url(
                        cap_url,
                        save_dir=eff_save,
                        grabbed_id=grabbed_id,
                        replace_download_id=replace_dl_id,
                        hidden_first=use_hidden,
                        unwrap_mode=unwrap_flag,
                        skip_preintercept=skip_preintercept,
                        route_spec=route_spec,
                        proxy_manager=self._proxy_mgr,
                        chromium_proxy_endpoint=chromium_ep,
                    )
                return False

            self._run_on_ui(_open_cap)
            self._reply(req_id, True, {"opened": True, "route_id": route_spec.route_id})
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

    def _handle_imported_file(self, req_id: str | None, content: str | None, fname: str | None) -> None:
        if content is None:
            self._reply(req_id, True, {"count": 0, "cancelled": True})
            return
        if content.startswith("__FILE_PATH__:"):
            p = Path(content[len("__FILE_PATH__:"):])
            try:
                if not p.is_file():
                    self._reply(req_id, False, error="Selected file could not be read.")
                    return
                size = p.stat().st_size
                ext_low = p.suffix.lower()
                if ext_low == ".torrent":
                    if size > MAX_TORRENT_IMPORT_BYTES:
                        self._reply(req_id, False, error="Torrent file exceeds 32 MB limit.")
                        return
                    with p.open("rb") as fh:
                        raw_t = fh.read(MAX_TORRENT_IMPORT_BYTES + 1)
                    if len(raw_t) > MAX_TORRENT_IMPORT_BYTES:
                        self._reply(req_id, False, error="Torrent file exceeds 32 MB limit.")
                        return
                    count = self.grab_torrent_bytes(raw_t, p.name)
                else:
                    if ext_low in _UNSUPPORTED_IMPORT_BINARY_EXTS:
                        self._reply(
                            req_id,
                            False,
                            error=f"Unsupported binary file ({ext_low}). Import a .torrent file or plain-text link list.",
                        )
                        return
                    if size > MAX_TEXT_IMPORT_BYTES:
                        self._reply(req_id, False, error="Link file exceeds 16 MB limit.")
                        return
                    with p.open("rb") as fh:
                        raw_txt = fh.read(MAX_TEXT_IMPORT_BYTES + 1)
                    if len(raw_txt) > MAX_TEXT_IMPORT_BYTES:
                        self._reply(req_id, False, error="Link file exceeds 16 MB limit.")
                        return
                    decoded_txt = _decode_imported_link_bytes(raw_txt)
                    if decoded_txt is None:
                        self._reply(
                            req_id,
                            False,
                            error="Unsupported binary file content. Import a .torrent file or plain-text link list.",
                        )
                        return
                    count = self.grab_links_from_text(
                        decoded_txt,
                        source=f"file:{p.name}",
                    )
                    if count == 0:
                        self.emit_event(
                            "toast",
                            {
                                "type": "warning",
                                "title": "No Links Found in File",
                                "message": f"{p.name} did not contain any valid URLs.",
                            },
                        )
                self._reply(req_id, True, {"count": count, "cancelled": False})
            except Exception as exc:
                self._reply(req_id, False, error=f"Failed to read file: {exc}")
            return
        if content.startswith(("__TORRENT_B64__:", "torrent-b64://")):
            try:
                prefix = "__TORRENT_B64__:" if content.startswith("__TORRENT_B64__:") else "torrent-b64://"
                b64_payload = content[len(prefix) :]
                raw = _decode_bounded_torrent_b64(b64_payload)
                count = self.grab_torrent_bytes(raw, fname or "download.torrent")
                self._reply(req_id, True, {"count": count, "cancelled": False})
            except Exception as exc:
                self._reply(req_id, False, error=f"Failed to import torrent: {exc}")
            return
        try:
            fname_ext = Path(fname or "").suffix.lower()
            if fname_ext in _UNSUPPORTED_IMPORT_BINARY_EXTS:
                self._reply(
                    req_id,
                    False,
                    error=f"Unsupported binary file ({fname_ext}). Import a .torrent file or plain-text link list.",
                )
                return
            if len(content) > MAX_TEXT_IMPORT_BYTES or len(content.encode("utf-8", errors="replace")) > MAX_TEXT_IMPORT_BYTES:
                self._reply(req_id, False, error="Link file exceeds 16 MB limit.")
                return
            if "\x00" in content[:8192]:
                self._reply(
                    req_id,
                    False,
                    error="Unsupported binary file content. Import a .torrent file or plain-text link list.",
                )
                return
            count = self.grab_links_from_text(content, source=f"file:{fname or 'links.txt'}")
            if count == 0:
                self.emit_event(
                    "toast",
                    {
                        "type": "warning",
                        "title": "No Links Found in File",
                        "message": f"{fname or 'Selected file'} did not contain any valid URLs.",
                    },
                )
            self._reply(req_id, True, {"count": count, "cancelled": False})
        except Exception as exc:
            self._reply(req_id, False, error=f"Failed to import links: {exc}")

    def _handle_paste_and_grab(
        self,
        req_id: str | None,
        text: str | None,
        instant: bool = False,
    ) -> None:
        if not text:
            self._reply(req_id, True, {"count": 0, "instant": instant, "empty_clipboard": True})
            return
        try:
            _validate_bounded_link_text(text)
            count = self.grab_links_from_text(
                text,
                source="instant" if instant else "paste",
                instant=instant,
            )
            self._reply(req_id, True, {"count": count, "instant": instant, "empty_clipboard": False})
        except Exception as exc:
            self._reply(req_id, False, error=self._redact_bridge_error(f"Paste & Grab failed: {exc}"))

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

    _RPC_ACTIONS = _RPC_ACTIONS

    def _execute_action(self, action: str, payload: dict[str, Any]) -> Any:
        """Dispatch an RPC action in O(1) via the `@_rpc_action` handler registry while honoring MRO/patching."""
        handler = self._RPC_ACTIONS.get(action)
        if handler is None:
            raise ValueError(f"Unknown action: {action}")
        bound = getattr(self, getattr(handler, "__name__", ""), None)
        if callable(bound):
            return bound(payload)
        return handler(self, payload)

    @_rpc_action('init')
    def _rpc_init(self, payload: dict[str, Any]) -> Any:
        return self._build_init_payload(reply_req_id=None)

    @_rpc_action('grab_links')
    def _rpc_grab_links(self, payload: dict[str, Any]) -> Any:
        raw_text = _validate_bounded_link_text(str(payload.get("text") or ""))
        source = str(payload.get("source") or "manual")
        count = self.grab_links_from_text(raw_text, source=source)
        return {"count": count}

    @_rpc_action('grab_torrent_b64')
    def _rpc_grab_torrent_b64(self, payload: dict[str, Any]) -> Any:
        b64 = str(payload.get("data") or "")
        fname = str(payload.get("filename") or "download.torrent")
        raw = _decode_bounded_torrent_b64(b64)
        count = self.grab_torrent_bytes(raw, fname)
        return {"count": count}

    @_rpc_action('instant_download')
    def _rpc_instant_download(self, payload: dict[str, Any]) -> Any:
        raw_text = _validate_bounded_link_text(str(payload.get("text") or ""))
        count = self.grab_links_from_text(raw_text, source="instant", instant=True)
        return {"count": count}

    @_rpc_action('grabber_start_selected')
    def _rpc_grabber_start_selected(self, payload: dict[str, Any]) -> Any:
        ids = payload.get("ids")
        started = self.start_grabbed_items(ids if isinstance(ids, list) else None)
        return {"started": started}

    @_rpc_action('grabber_set_all_format')
    def _rpc_grabber_set_all_format(self, payload: dict[str, Any]) -> Any:
        fmt = str(payload.get("selected_format") or "best")
        with self._grab_lock:
            for g in self._grabbed:
                if g.engine == "ytdlp":
                    self._apply_grabbed_format(g, fmt)
        self._emit_grabber()
        return {"ok": True}

    @_rpc_action('grabber_set_all_dir')
    def _rpc_grabber_set_all_dir(self, payload: dict[str, Any]) -> Any:
        new_dir = str(payload.get("save_dir") or "").strip()
        if new_dir:
            with self._grab_lock:
                for g in self._grabbed:
                    g.save_dir = new_dir
            self._emit_grabber()
        return {"ok": True}

    @_rpc_action('grabber_set_package_dir')
    def _rpc_grabber_set_package_dir(self, payload: dict[str, Any]) -> Any:
        pkg = str(payload.get("package_name") or "")
        new_dir = str(payload.get("save_dir") or "").strip()
        raw_ids = payload.get("ids")
        id_set = {str(x) for x in raw_ids} if isinstance(raw_ids, list) else None
        if new_dir and (pkg or id_set):
            with self._grab_lock:
                for g in self._grabbed:
                    if id_set is not None:
                        if g.id in id_set:
                            g.save_dir = new_dir
                    elif (g.package_name or "Grabbed Links") == pkg:
                        g.save_dir = new_dir
            self._emit_grabber()
        return {"ok": True}

    @_rpc_action('grabber_toggle_package')
    def _rpc_grabber_toggle_package(self, payload: dict[str, Any]) -> Any:
        pkg = str(payload.get("package_name") or "")
        selected = bool(payload.get("selected", True))
        with self._grab_lock:
            for g in self._grabbed:
                if (g.package_name or "Grabbed Links") == pkg and g.status != "error":
                    g.selected = selected
        self._emit_grabber()
        return {"ok": True}

    @_rpc_action('grabber_update_item')
    def _rpc_grabber_update_item(self, payload: dict[str, Any]) -> Any:
        item_id = str(payload.get("id") or "")
        self._update_grabbed_item(item_id, payload)
        return {"ok": True}

    @_rpc_action('grabber_set_selected_batch')
    def _rpc_grabber_set_selected_batch(self, payload: dict[str, Any]) -> Any:
        raw_ids = payload.get("ids")
        selected = bool(payload.get("selected", True))
        id_set = {str(x) for x in raw_ids} if isinstance(raw_ids, list) else set()
        if id_set:
            with self._grab_lock:
                for g in self._grabbed:
                    if g.id in id_set and g.status != "error":
                        g.selected = selected
            self._emit_grabber()
        return {"ok": True}

    @_rpc_action('grabber_remove')
    def _rpc_grabber_remove(self, payload: dict[str, Any]) -> Any:
        item_id = str(payload.get("id") or "")
        with self._grab_lock:
            self._grabbed = [g for g in self._grabbed if g.id != item_id]
        self._emit_grabber()
        return {"ok": True}

    @_rpc_action('grabber_remove_package')
    def _rpc_grabber_remove_package(self, payload: dict[str, Any]) -> Any:
        pkg = str(payload.get("package_name") or "")
        raw_ids = payload.get("ids")
        id_set = {str(x) for x in raw_ids} if isinstance(raw_ids, list) else None
        if id_set is not None:
            if id_set:
                with self._grab_lock:
                    self._grabbed = [g for g in self._grabbed if g.id not in id_set]
                self._emit_grabber()
        elif pkg:
            with self._grab_lock:
                self._grabbed = [g for g in self._grabbed if (g.package_name or "Grabbed Links") != pkg]
            self._emit_grabber()
        return {"ok": True}

    @_rpc_action('grabber_clear_errors')
    def _rpc_grabber_clear_errors(self, payload: dict[str, Any]) -> Any:
        with self._grab_lock:
            before = len(self._grabbed)
            self._grabbed = [g for g in self._grabbed if g.status != "error"]
            removed = before - len(self._grabbed)
        if removed:
            self._emit_grabber()
        return {"ok": True, "removed": removed}

    @_rpc_action('grabber_retry_item')
    def _rpc_grabber_retry_item(self, payload: dict[str, Any]) -> Any:
        item_id = str(payload.get("id") or "")
        target_url = ""
        save_dir_hint = ""
        with self._grab_lock:
            for idx, g in enumerate(self._grabbed):
                if g.id == item_id:
                    if extract_urls(g.url):
                        target_url = g.url
                        save_dir_hint = g.save_dir
                        self._grabbed.pop(idx)
                    break
        if target_url:
            self._emit_grabber()
            count = self.grab_links_from_text(
                target_url,
                source="retry",
                default_save_dir=save_dir_hint,
            )
            return {"ok": True, "count": count}
        return {"ok": False, "count": 0}

    @_rpc_action('grabber_retry_failed')
    def _rpc_grabber_retry_failed(self, payload: dict[str, Any]) -> Any:
        retry_entries: list[tuple[str, str]] = []
        with self._grab_lock:
            kept: list[GrabbedItem] = []
            for g in self._grabbed:
                if g.status == "error" and g.url and extract_urls(g.url):
                    retry_entries.append((g.url, g.save_dir))
                else:
                    kept.append(g)
            self._grabbed = kept
        if retry_entries:
            self._emit_grabber()
            by_dir: dict[str, list[str]] = {}
            for u, sdir in retry_entries:
                by_dir.setdefault(sdir or "", []).append(u)
            total_retried = 0
            for sdir, url_list in by_dir.items():
                total_retried += self.grab_links_from_text(
                    "\n".join(url_list),
                    source="retry_batch",
                    default_save_dir=sdir,
                )
            return {"ok": True, "count": total_retried}
        return {"ok": True, "count": 0}

    @_rpc_action('grabber_clear')
    def _rpc_grabber_clear(self, payload: dict[str, Any]) -> Any:
        with self._grab_lock:
            self._grab_generation += 1
            self._grabbed.clear()
        self._emit_grabber()
        return {"ok": True}

    @_rpc_action('grabber_sort_fastest')
    def _rpc_grabber_sort_fastest(self, payload: dict[str, Any]) -> Any:
        with self._grab_lock:
            self._grabbed.sort(
                key=lambda g: (
                    1 if g.status == "error" else 0,
                    classify_host_speed(
                        g.url,
                        is_debrid=(
                            g.status != "error"
                            and (
                                g.speed_tier == "debrid"
                                or g.package_name.startswith("Debrid (")
                                or any(f.get("label") == "Debrid Direct" for f in (g.formats or []))
                            )
                        ),
                        engine=g.engine,
                    )[0],
                )
            )
        self._emit_grabber()
        return {"ok": True}

    @_rpc_action('grabber_toggle_all')
    def _rpc_grabber_toggle_all(self, payload: dict[str, Any]) -> Any:
        selected = bool(payload.get("selected", True))
        with self._grab_lock:
            for g in self._grabbed:
                if g.status != "error":
                    g.selected = selected
        self._emit_grabber()
        return {"ok": True}

    @_rpc_action('download_pause')
    def _rpc_download_pause(self, payload: dict[str, Any]) -> Any:
        self.downloader.pause(str(payload.get("id") or ""))
        return {"ok": True}

    @_rpc_action('download_resume')
    def _rpc_download_resume(self, payload: dict[str, Any]) -> Any:
        self.downloader.resume(str(payload.get("id") or ""))
        return {"ok": True}

    @_rpc_action('download_retry')
    def _rpc_download_retry(self, payload: dict[str, Any]) -> Any:
        self.downloader.retry(str(payload.get("id") or ""))
        return {"ok": True}

    @_rpc_action('download_move_top')
    def _rpc_download_move_top(self, payload: dict[str, Any]) -> Any:
        self.downloader.move_to_top(str(payload.get("id") or ""))
        return {"ok": True}

    @_rpc_action('download_force_start')
    def _rpc_download_force_start(self, payload: dict[str, Any]) -> Any:
        self.downloader.force_start(str(payload.get("id") or ""))
        return {"ok": True}

    @_rpc_action('torrent_stop_seeding')
    def _rpc_torrent_stop_seeding(self, payload: dict[str, Any]) -> Any:
        self.downloader.stop_seeding(str(payload.get("id") or ""))
        return {"ok": True}

    @_rpc_action('download_compute_sha256')
    def _rpc_download_compute_sha256(self, payload: dict[str, Any]) -> Any:
        did = str(payload.get("id") or "")
        digest = self.downloader.compute_sha256(did)
        return {"id": did, "sha256": digest}

    @_rpc_action('download_redownload')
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
            # Debrid was disabled since the original transfer: clear "Debrid Direct" and "Debrid (...)"
            # so the item cannot bypass always_proxy or quota/proxy rotation on re-download.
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

    @_rpc_action('download_remove')
    def _rpc_download_remove(self, payload: dict[str, Any]) -> Any:
        self.downloader.remove(
            str(payload.get("id") or ""),
            delete_file=bool(payload.get("delete_file", False)),
        )
        return {"ok": True}

    @_rpc_action('download_start_all')
    def _rpc_download_start_all(self, payload: dict[str, Any]) -> Any:
        self.downloader.start_all()
        return {"ok": True}

    @_rpc_action('download_retry_failed')
    def _rpc_download_retry_failed(self, payload: dict[str, Any]) -> Any:
        count = self.downloader.retry_failed()
        return {"ok": True, "count": count}

    @_rpc_action('download_pause_all')
    def _rpc_download_pause_all(self, payload: dict[str, Any]) -> Any:
        self.downloader.pause_all()
        return {"ok": True}

    @_rpc_action('download_clear_completed')
    def _rpc_download_clear_completed(self, payload: dict[str, Any]) -> Any:
        self.downloader.clear_completed()
        return {"ok": True}

    @_rpc_action('download_set_archive_password')
    def _rpc_download_set_archive_password(self, payload: dict[str, Any]) -> Any:
        did = str(payload.get("id") or "")
        pw = str(payload.get("password") or "")
        save_to_list = bool(payload.get("save_to_list", True))
        extract_now = bool(payload.get("extract_now", False))
        res = self.downloader.set_archive_password(
            did, pw, save_to_list=save_to_list, extract_now=extract_now
        )
        if res.get("settings_updated"):
            with self._settings_lock:
                self.settings = self.downloader.settings
                if hasattr(self.window, "settings"):
                    self.window.settings = self.settings
                settings_dict = self.settings.to_dict()
            self.emit_event(
                "settings_updated",
                {**settings_dict, **self._get_disk_usage()},
            )
        else:
            with self._settings_lock:
                settings_dict = self.settings.to_dict()
        return {**res, "settings": settings_dict}

    @_rpc_action('open_file')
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
        if not path.exists() and path.suffix.lower() == ".torrent":
            stripped = path.with_suffix("")
            if stripped.exists():
                path = stripped
        if not path.exists() and item_fname:
            alt = Path(item_sdir) / item_fname
            if alt.exists():
                path = alt
            elif alt.suffix.lower() == ".torrent" and alt.with_suffix("").exists():
                path = alt.with_suffix("")
        if path.exists():
            if not open_path(path):
                raise RuntimeError("No application found to open this file")
            return {"ok": True}
        raise FileNotFoundError(f"File not found: {path}")

    @_rpc_action('open_folder')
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
                if ext_p.exists():
                    if open_path(ext_p):
                        return {"ok": True}
                    raise RuntimeError("No file manager found to open extracted folder")
        if not raw_path and item_dict is not None:
            base_dir = Path(item_sdir)
            cand = base_dir / item_fname if item_fname else base_dir
            if not cand.exists() and cand.suffix.lower() == ".torrent" and cand.with_suffix("").exists():
                cand = cand.with_suffix("")
            raw_path = str(cand if cand.exists() else base_dir)
        path = Path(raw_path or self.settings.download_dir)
        if not path.exists() and path.suffix.lower() == ".torrent" and path.with_suffix("").exists():
            path = path.with_suffix("")
        matched_item = False
        if extra_fname and path.is_dir():
            cand_f = path / extra_fname
            if cand_f.exists():
                path = cand_f
                matched_item = True
            elif cand_f.suffix.lower() == ".torrent" and cand_f.with_suffix("").exists():
                path = cand_f.with_suffix("")
                matched_item = True
        if path.is_file():
            if reveal_in_file_manager(path):
                return {"ok": True}
            if open_path(path.parent):
                return {"ok": True}
            raise RuntimeError("No file manager found to reveal this file")
        is_item_dir = False
        if path.is_dir():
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
        target = path if path.is_dir() else path.parent
        if not target.exists():
            target.mkdir(parents=True, exist_ok=True)
        if not open_path(target):
            raise RuntimeError("No file manager found to open this folder")
        return {"ok": True}

    @_rpc_action('update_settings')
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

    @_rpc_action('cookies_test')
    def _rpc_cookies_test(self, payload: dict[str, Any]) -> Any:
        res = prepare_cookies(
            str(payload.get("source") or self.settings.cookies_browser),
            str(payload.get("file") if payload.get("file") is not None else self.settings.cookies_file),
            force=True,
        )
        return {"ok": res.ok, "count": res.count, "message": res.message}

    @_rpc_action('cookies_browsers')
    def _rpc_cookies_browsers(self, payload: dict[str, Any]) -> Any:
        return {"browsers": installed_browsers()}

    @_rpc_action('quotas_get')
    def _rpc_quotas_get(self, payload: dict[str, Any]) -> Any:
        return self.downloader.quotas.get_snapshot()

    @_rpc_action('quotas_clear_cooldown')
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

    @_rpc_action('quotas_reset_usage')
    def _rpc_quotas_reset_usage(self, payload: dict[str, Any]) -> Any:
        host_key = str(payload.get("host_key") or "").strip().lower()
        if host_key:
            self.downloader.quotas.reset_usage(host_key)
            self._emit_downloads_update()
        return self.downloader.quotas.get_snapshot()

    @_rpc_action('proxy_list')
    def _rpc_proxy_list(self, payload: dict[str, Any]) -> Any:
        pm = self._proxy_mgr
        return {
            "proxies": pm.list_proxies(for_ui=True),
            "summary": pm.get_summary(self.settings),
        }

    @_rpc_action('proxy_add')
    def _rpc_proxy_add(self, payload: dict[str, Any]) -> Any:
        pm = self._proxy_mgr
        added = pm.add_proxies(str(payload.get("text") or ""))
        snap = self._emit_proxies_updated()
        self._reconcile_all_proxy_routes()
        return {
            "proxies": snap["proxies"],
            "added": added,
            "summary": snap["summary"],
        }

    @_rpc_action('proxy_add_preset')
    def _rpc_proxy_add_preset(self, payload: dict[str, Any]) -> Any:
        pm = self._proxy_mgr
        preset_entry = pm.add_preset(str(payload.get("preset") or ""))
        snap = self._emit_proxies_updated()
        self._reconcile_all_proxy_routes()
        return {
            "proxies": snap["proxies"],
            "added": [preset_entry],
            "summary": snap["summary"],
        }

    @_rpc_action('proxy_update')
    def _rpc_proxy_update(self, payload: dict[str, Any]) -> Any:
        pm = self._proxy_mgr
        pm.update_proxy(str(payload.get("id") or ""), dict(payload.get("patch") or {}))
        snap = self._emit_proxies_updated()
        self._reconcile_all_proxy_routes()
        return {
            "proxies": snap["proxies"],
            "summary": snap["summary"],
        }

    @_rpc_action('proxy_remove')
    def _rpc_proxy_remove(self, payload: dict[str, Any]) -> Any:
        pm = self._proxy_mgr
        pm.remove_proxy(str(payload.get("id") or ""))
        snap = self._emit_proxies_updated()
        self._reconcile_all_proxy_routes()
        return {
            "proxies": snap["proxies"],
            "summary": snap["summary"],
        }

    @_rpc_action('proxy_clear')
    def _rpc_proxy_clear(self, payload: dict[str, Any]) -> Any:
        pm = self._proxy_mgr
        pm.clear_proxies()
        snap = self._emit_proxies_updated()
        self._reconcile_all_proxy_routes()
        return {
            "proxies": [],
            "summary": snap["summary"],
        }

    @_rpc_action('proxies_discover_local', 'proxy_discover_local')
    def _rpc_proxies_discover_local(self, payload: dict[str, Any]) -> Any:
        return self._run_local_proxy_discovery(
            notify_toast=bool(payload.get("notify", True)),
            force_scan=True,
        )

    @_rpc_action('proxy_test')
    def _rpc_proxy_test(self, payload: dict[str, Any]) -> Any:
        pm = self._proxy_mgr
        pid = str(payload.get("id") or "").strip()
        results = [pm.test_proxy(pid)] if pid else pm.test_all_proxies()
        snap = self._emit_proxies_updated()
        self._reconcile_all_proxy_routes()
        return {
            "proxies": snap["proxies"],
            "results": results,
            "summary": snap["summary"],
        }

    @_rpc_action('reconnect_test')
    def _rpc_reconnect_test(self, payload: dict[str, Any]) -> Any:
        test_fn = getattr(self.downloader, "test_reconnect", None)
        if callable(test_fn):
            res = test_fn()
            if isinstance(res, dict):
                if "message" in res and isinstance(res["message"], str):
                    res = {**res, "message": self._redact_bridge_error(res["message"])}
                return res
        return {
            "ok": False,
            "old_ip": "",
            "new_ip": "",
            "message": "Reconnect engine unavailable",
        }

    @_rpc_action('debrid_test')
    def _rpc_debrid_test(self, payload: dict[str, Any]) -> Any:
        provider = str(payload.get("provider") or self.settings.debrid_provider)
        api_key = str(payload.get("api_key") if payload.get("api_key") is not None else self.settings.debrid_api_key)
        if (
            not bool(getattr(self.settings, "proxy_bypass_debrid", True))
            and str(getattr(self.settings, "proxy_mode", "off") or "off") != "off"
        ):
            _DEBRID_API_URLS = {
                "realdebrid": "https://api.real-debrid.com/",
                "alldebrid": "https://api.alldebrid.com/",
                "torbox": "https://api.torbox.app/",
                "debridlink": "https://debrid-link.com/",
                "premiumize": "https://www.premiumize.me/",
            }
            prov_url = _DEBRID_API_URLS.get(provider.strip().lower(), "")
            prov_hk = host_key_from_url(prov_url) if prov_url else ""
            try:
                rt = self._proxy_mgr.select_route(self.settings, host_key=prov_hk, url=prov_url, is_debrid=True)
            except NoHealthyProxyError as exc:
                return {"ok": False, "message": self._redact_bridge_error(str(exc))}
            if rt.proxy_url:
                return test_debrid_account(provider, api_key, proxy_url=rt.proxy_url)
        return test_debrid_account(provider, api_key)

    @_rpc_action('open_external_url')
    def _rpc_open_external_url(self, payload: dict[str, Any]) -> Any:
        open_external_url(str(payload.get("url") or ""))
        return {"ok": True}

    @_rpc_action('get_legal_doc')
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

    @_rpc_action('get_engines')
    def _rpc_get_engines(self, payload: dict[str, Any]) -> Any:
        bt_info = detect_torrent_engines(self.settings.torrent_engine, force_refresh=True)
        return {
            "engines": get_engine_status(self.settings.torrent_engine, bt_info=bt_info),
            "torrent_engines": bt_info,
            "capture_browsers": detect_capture_browsers(self.settings.capture_browser),
        }

    @_rpc_action('check_updates')
    def _rpc_check_updates(self, payload: dict[str, Any]) -> Any:
        pypi_route, _ = self._select_pypi_route_and_pip_proxy(need_pip_proxy=False)
        res = (
            check_package_updates(proxy_url=pypi_route.proxy_url)
            if pypi_route.proxy_url
            else check_package_updates()
        )
        self.emit_event("updates_checked", res)
        return res

    @_rpc_action('update_packages')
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

    def grab_torrent_bytes(self, raw_bytes: bytes, source_name: str = "download.torrent") -> int:
        """Analyze a dropped or selected .torrent binary file into LinkGrabber."""
        items = analyze_torrent_source(source_name, raw_bytes=raw_bytes)
        added = 0
        with self._grab_lock:
            existing_keys = {(g.url, g.resolved_url) for g in self._grabbed}
            new_items: list[GrabbedItem] = []
            for item in items:
                if not item.save_dir:
                    item.save_dir = self.settings.download_dir
                key = (item.url, item.resolved_url)
                if key not in existing_keys:
                    new_items.append(item)
                    existing_keys.add(key)
                    added += 1
            if new_items:
                self._grabbed = new_items + self._grabbed
        self._emit_grabber()
        if added == 0 and items:
            self.emit_event(
                "toast",
                {
                    "type": "info",
                    "title": "Torrent Already Staged",
                    "message": f"{source_name} is already in LinkGrabber.",
                },
            )
        return added

    def grab_links_from_text(
        self,
        raw_text: str,
        source: str = "manual",
        instant: bool = False,
        *,
        default_save_dir: str = "",
    ) -> int:
        """Extract URLs from text and analyze each asynchronously into LinkGrabber (or start directly)."""
        if getattr(self, "_shutting_down", False):
            return 0
        _validate_bounded_link_text(raw_text)
        urls = extract_urls(raw_text)
        if not urls:
            if source in ("manual", "instant"):
                self.emit_event(
                    "toast",
                    {
                        "type": "warning",
                        "title": "No Valid URLs Found",
                        "message": "Paste any HTTP/HTTPS, FTP, MEGA, or magnet: link (or drop a .torrent file).",
                    },
                )
            return 0

        deep_scan = self.settings.deep_page_scan
        def_quality = self.settings.default_quality
        auto_direct = self.settings.auto_start_direct
        cookies_browser = self.settings.cookies_browser
        cookies_file = self.settings.cookies_file
        debrid_provider = self.settings.debrid_provider
        debrid_api_key = self.settings.debrid_api_key
        target_save_dir = default_save_dir or self.settings.download_dir
        cookie_check_lock = threading.Lock()
        cookie_checked = [False]

        def _url_needs_cookies(u: str) -> bool:
            low = u.lower()
            host = (urlparse(u).hostname or "").lower()
            return not (
                low.startswith(("magnet:", "ftp://", "ftps://", "data:"))
                or host in ("mega.nz", "mega.co.nz")
                or host.endswith((".mega.nz", ".mega.co.nz"))
            )

        with self._grab_lock:
            self._analyzing_count += len(urls)
            grab_gen = self._grab_generation
        self._emit_grabber(immediate=True)

        def analyze_one(target_url: str) -> None:
            direct_enqueue: list[DownloadItem] = []
            auto_started_direct = False
            staged_error_without_capture = False
            selected_route = RouteSpec.direct()
            no_healthy_proxy_exc: NoHealthyProxyError | None = None
            bypass_debrid = bool(getattr(self.settings, "proxy_bypass_debrid", True))
            try:
                # Evaluate proxy policy against the real destination of static query redirectors (l.facebook.com/l.php?u=...)
                route_url = unwrap_static_redirects(target_url)
                is_ftp_scheme = route_url.lower().startswith(("ftp://", "ftps://"))
                is_non_proxy_scheme = route_url.lower().startswith(("magnet:", "ftp://", "ftps://", "data:"))
                target_hk = "" if is_non_proxy_scheme else host_key_from_url(route_url)
                cur_pmode = str(getattr(self.settings, "proxy_mode", "off") or "off")
                if is_ftp_scheme and cur_pmode == "always_proxy" and self._proxy_mgr.is_always_proxy_required(
                    self.settings, url=route_url
                ):
                    raise NoHealthyProxyError(
                        "Always-Proxy mode blocks direct FTP/FTPS connections to prevent real-IP leaks. "
                        "Switch Proxy Mode to Auto-Rotate or Off, or exclude this host in Proxy Hosts Filter."
                    )
                use_ds_off = (
                    not is_non_proxy_scheme
                    and cur_pmode == "off"
                    and bool(getattr(self.settings, "dual_stack_failover", True))
                    and bool(target_hk)
                    and self.downloader.quotas.get_active_cooldown(target_hk, "direct") > time.time()
                )
                if (not is_non_proxy_scheme) and (cur_pmode != "off" or use_ds_off):
                    is_debrid_cand = bool(
                        debrid_provider != "none"
                        and debrid_api_key.strip()
                        and (is_debrid_only_host(route_url) or self._is_debrid_cdn_url(route_url))
                    )
                    try:
                        selected_route = self._proxy_mgr.select_route(
                            self.settings,
                            host_key=target_hk,
                            url=route_url,
                            is_debrid=is_debrid_cand,
                        )
                    except NoHealthyProxyError as nhp_exc:
                        if debrid_provider != "none" and debrid_api_key.strip() and bypass_debrid:
                            no_healthy_proxy_exc = nhp_exc
                            selected_route = RouteSpec.direct()
                        else:
                            raise
                if cookies_browser != "none" and _url_needs_cookies(target_url):
                    should_check_cookies = False
                    with cookie_check_lock:
                        if not cookie_checked[0]:
                            cookie_checked[0] = True
                            should_check_cookies = True
                    if should_check_cookies:
                        ck = prepare_cookies(cookies_browser, cookies_file)
                        if not ck.ok:
                            self.emit_event(
                                "toast",
                                {
                                    "type": "warning",
                                    "title": "Cookies unavailable",
                                    "message": ck.message + " Continuing without cookies.",
                                },
                            )
                analyze_kwargs: dict[str, Any] = {
                    "deep_page_scan": deep_scan,
                    "default_quality": def_quality,
                    "cookies_browser": cookies_browser,
                    "cookies_file": cookies_file,
                    "debrid_provider": debrid_provider,
                    "debrid_api_key": debrid_api_key,
                }
                route_extra_kw: dict[str, Any] = {}
                if selected_route.proxy_url:
                    if callable_accepts_kwarg(analyze_url, "proxy_url"):
                        route_extra_kw["proxy_url"] = selected_route.proxy_url
                    elif cur_pmode == "always_proxy":
                        raise NoHealthyProxyError("Link analyzer cannot honor the Always-Proxy route; refusing a direct retry.")
                if getattr(selected_route, "local_address", "") and callable_accepts_kwarg(analyze_url, "local_address"):
                    route_extra_kw["local_address"] = selected_route.local_address
                always_proxy_active = cur_pmode == "always_proxy" and self._proxy_mgr.is_always_proxy_required(
                    self.settings, url=route_url
                )
                policy_kw: dict[str, Any] = {}
                if callable_accepts_kwarg(analyze_url, "proxy_bypass_debrid"):
                    policy_kw["proxy_bypass_debrid"] = bypass_debrid
                if no_healthy_proxy_exc is not None and callable_accepts_kwarg(analyze_url, "debrid_only"):
                    policy_kw["debrid_only"] = True
                if (
                    cur_pmode == "always_proxy"
                    and not selected_route.proxy_url
                    and callable_accepts_kwarg(analyze_url, "allow_magnet_cache")
                ):
                    policy_kw["allow_magnet_cache"] = False
                if always_proxy_active and callable_accepts_kwarg(analyze_url, "allow_direct_ftp"):
                    policy_kw["allow_direct_ftp"] = False
                if (
                    cur_pmode == "always_proxy"
                    and not selected_route.proxy_url
                    and callable_accepts_kwarg(analyze_url, "proxy_required_check")
                ):
                    pm_ref, s_ref = self._proxy_mgr, self.settings
                    has_deb = self._debrid_provider_configured()
                    policy_kw["proxy_required_check"] = lambda u: (
                        pm_ref.is_always_proxy_required(s_ref, url=u)
                        and not (bypass_debrid and has_deb and (is_debrid_only_host(u) or self._is_debrid_cdn_url(u)))
                    )
                # kwargs are filtered upfront: a TypeError raised inside analysis must never trigger an unproxied retry
                eff_analyze_url = route_url if no_healthy_proxy_exc is not None else target_url
                found = analyze_url(eff_analyze_url, **analyze_kwargs, **route_extra_kw, **policy_kw)
                if no_healthy_proxy_exc is not None:
                    has_debrid_item = any(
                        it.status != "error"
                        and (
                            it.speed_tier == "debrid"
                            or it.package_name.startswith("Debrid (")
                            or any(f.get("label") == "Debrid Direct" for f in (it.formats or []))
                        )
                        for it in found
                    )
                    if not has_debrid_item:
                        raise no_healthy_proxy_exc
                    nhp_err_msg = self._redact_bridge_error(str(no_healthy_proxy_exc), extra_route=selected_route)[:280]
                else:
                    nhp_err_msg = ""
                with self._grab_lock:
                    if self._grab_generation != grab_gen:
                        return
                for item in found:
                    if not item.save_dir:
                        item.save_dir = target_save_dir
                    item_is_debrid = item.status != "error" and (
                        item.speed_tier == "debrid"
                        or item.package_name.startswith("Debrid (")
                        or any(f.get("label") == "Debrid Direct" for f in (item.formats or []))
                    )
                    if (item_is_debrid and bypass_debrid) or (
                        item.status != "error" and item.engine in ("torrent", "ftp", "data")
                    ):
                        item.route_id = "direct"
                        item.route_label = ""
                    elif no_healthy_proxy_exc is not None:
                        item.status = "error"
                        item.selected = False
                        item.resolved_url = item.url
                        item.route_id = "direct"
                        item.route_label = ""
                        item.error = nhp_err_msg
                    else:
                        item.route_id = selected_route.route_id
                        item.route_label = (
                            "" if selected_route.route_id == "direct" else _sanitize_route_label(selected_route.label)
                        )
                    if item.error:
                        item.error = self._redact_bridge_error(item.error, extra_route=selected_route)

                ready_items = [it for it in found if it.status != "error"]
                error_items = [it for it in found if it.status == "error"]
                is_auto_direct = (
                    auto_direct
                    and len(found) == 1
                    and len(ready_items) == 1
                    and ready_items[0].engine in ("http", "ftp", "mega")
                )
                should_instant = bool(instant and ready_items) or is_auto_direct
                auto_started_direct = bool(is_auto_direct and not instant)
                if should_instant:
                    ready_urls = {it.url for it in ready_items}
                    with self._grab_lock:
                        if self._grab_generation != grab_gen:
                            return
                        if ready_urls:
                            self._grabbed = [
                                g for g in self._grabbed if not (g.status == "error" and g.url in ready_urls)
                            ]
                    cand_dls = [self._grabbed_to_download_item(item) for item in ready_items]
                    # Prevent accidental double-click / re-paste duplicate active transfers (torrents dedupe by infohash)
                    active_dl_keys: set[tuple[str, str]] = set()
                    try:
                        snap_now = self.downloader.get_snapshot()
                        for ex in (snap_now.get("downloads") or snap_now.get("items") or []) if isinstance(snap_now, dict) else []:
                            if (
                                isinstance(ex, dict)
                                and ex.get("engine") != "torrent"
                                and ex.get("status") in ("queued", "downloading", "paused", "extracting")
                            ):
                                active_dl_keys.add((str(ex.get("url") or ""), str(ex.get("filename") or "").lower()))
                    except Exception:
                        pass
                    skipped_dups = 0
                    for cand_dl in cand_dls:
                        ckey = (cand_dl.url, (cand_dl.filename or "").lower())
                        if cand_dl.engine != "torrent" and ckey in active_dl_keys:
                            skipped_dups += 1
                            continue
                        direct_enqueue.append(cand_dl)
                        active_dl_keys.add(ckey)
                    if skipped_dups and not direct_enqueue:
                        self.emit_event(
                            "toast",
                            {
                                "type": "info",
                                "title": "Already in Queue",
                                "message": "This transfer is already active or queued in Downloads.",
                            },
                        )
                stage_items = error_items if should_instant else found
                gate_item: GrabbedItem | None = None
                if stage_items:
                    with self._grab_lock:
                        if self._grab_generation != grab_gen:
                            direct_enqueue.clear()
                            return
                        ready_stage_urls = {it.url for it in stage_items if it.status != "error"}
                        if ready_stage_urls:
                            self._grabbed = [
                                g for g in self._grabbed if not (g.status == "error" and g.url in ready_stage_urls)
                            ]
                        existing_ready_keys = {(g.url, g.resolved_url) for g in self._grabbed if g.status != "error"}
                        existing_ready_canon = {
                            (g.url, (g.filename or "").lower())
                            for g in self._grabbed
                            if g.status != "error" and g.url
                        }
                        existing_err_by_url = {g.url: g for g in self._grabbed if g.status == "error"}
                        new_items: list[GrabbedItem] = []
                        for item in stage_items:
                            if item.status == "error":
                                prev_err = existing_err_by_url.get(item.url)
                                if prev_err is not None:
                                    prev_err.error = item.error
                                    prev_err.can_open_browser = item.can_open_browser
                                    prev_err.route_id = item.route_id
                                    prev_err.route_label = item.route_label
                                    if len(error_items) == 1 and item is error_items[0]:
                                        gate_item = prev_err
                                    continue
                                existing_err_by_url[item.url] = item
                                new_items.append(item)
                                if len(error_items) == 1 and item is error_items[0]:
                                    gate_item = item
                            else:
                                key = (item.url, item.resolved_url)
                                ckey = (item.url, (item.filename or "").lower())
                                if key not in existing_ready_keys and (not item.url or ckey not in existing_ready_canon):
                                    new_items.append(item)
                                    existing_ready_keys.add(key)
                                    if item.url:
                                        existing_ready_canon.add(ckey)
                        if new_items:
                            self._grabbed = new_items + self._grabbed
                will_auto_open = (
                    no_healthy_proxy_exc is None
                    and not getattr(self, "_shutting_down", False)
                    and source not in ("clipboard", "retry_batch")
                    and len(urls) == 1
                    and len(error_items) == 1
                    and error_items[0].can_open_browser
                    and (instant or self.settings.auto_open_capture)
                )
                if will_auto_open:
                    target_gate = gate_item or error_items[0]
                    self._run_on_ui(
                        lambda tg=target_gate: self._auto_open_capture_if_idle(
                            tg.url,
                            tg.save_dir,
                            tg.id,
                            tg.error,
                        )
                    )
                elif instant and error_items and not direct_enqueue:
                    staged_error_without_capture = True
            except Exception as exc:
                redacted_exc = self._redact_bridge_error(f"Analysis failed: {exc}", extra_route=selected_route)[:280]
                err_item = GrabbedItem(
                    url=target_url,
                    resolved_url=target_url,
                    filename=target_url.rsplit("/", 1)[-1][:80] or "link",
                    package_name="Link Error",
                    save_dir=target_save_dir,
                    engine="http",
                    selected=False,
                    status="error",
                    can_open_browser=target_url.lower().startswith(("http://", "https://")),
                    error=redacted_exc,
                    route_id=selected_route.route_id,
                    route_label="" if selected_route.is_direct else _sanitize_route_label(selected_route.label),
                )
                with self._grab_lock:
                    if self._grab_generation == grab_gen:
                        prev_err = next((g for g in self._grabbed if g.status == "error" and g.url == target_url), None)
                        if prev_err is not None:
                            prev_err.error = err_item.error
                            prev_err.can_open_browser = err_item.can_open_browser
                            prev_err.route_id = err_item.route_id
                            prev_err.route_label = err_item.route_label
                        else:
                            self._grabbed.insert(0, err_item)
                if instant:
                    staged_error_without_capture = True
            finally:
                remaining_analyzing = 0
                with self._grab_lock:
                    self._analyzing_count = max(0, self._analyzing_count - 1)
                    remaining_analyzing = self._analyzing_count
                    if self._grab_generation != grab_gen:
                        direct_enqueue.clear()
                if not getattr(self, "_shutting_down", False):
                    if direct_enqueue:
                        self.downloader.enqueue_items(direct_enqueue)
                        toast_payload = {
                            "type": "success",
                            "title": "Download Started",
                            "message": f"Queued {len(direct_enqueue)} transfer{'s' if len(direct_enqueue) > 1 else ''}.",
                        }
                        want_dl_nav = bool(auto_started_direct and source in ("manual", "paste", "cli", "capture_unwrap"))
                        vlock = getattr(self.window, "_view_lock", None)
                        ui_ready = True
                        if vlock is not None:
                            with vlock:
                                ui_ready = bool(getattr(self.window, "_ui_initialized", True))
                                if not ui_ready:
                                    if want_dl_nav and hasattr(self.window, "_pending_view"):
                                        self.window._pending_view = "downloads"
                                    pt = getattr(self.window, "_pending_toasts", None)
                                    if isinstance(pt, list):
                                        pt.append(toast_payload)
                        if ui_ready:
                            if want_dl_nav:
                                self.emit_event("navigate_view", {"view": "downloads"})
                            self.emit_event("toast", toast_payload)
                    elif staged_error_without_capture:
                        self.emit_event(
                            "toast",
                            {
                                "type": "warning",
                                "title": "Needs Attention in LinkGrabber",
                                "message": "Could not start directly — check the error card in LinkGrabber to retry or verify.",
                            },
                        )
                    self._emit_grabber(immediate=(remaining_analyzing == 0))

        if source == "clipboard":
            self.emit_event(
                "toast",
                {
                    "type": "info",
                    "title": "Clipboard Link Captured",
                    "message": f"Analyzing {len(urls)} link{'s' if len(urls) > 1 else ''}…",
                },
            )
        elif source == "cli":
            cli_toast = {
                "type": "info",
                "title": "Link Opened in AetherDL",
                "message": f"Analyzing {len(urls)} link{'s' if len(urls) > 1 else ''} in LinkGrabber…",
            }
            vlock = getattr(self.window, "_view_lock", None)
            ui_ready = True
            if vlock is not None:
                with vlock:
                    ui_ready = bool(getattr(self.window, "_ui_initialized", True))
                    if not ui_ready:
                        if hasattr(self.window, "_pending_view") and not getattr(self.window, "_pending_view", ""):
                            self.window._pending_view = "grabber"
                        pt = getattr(self.window, "_pending_toasts", None)
                        if isinstance(pt, list):
                            pt.append(cli_toast)
            if ui_ready:
                self.emit_event("navigate_view", {"view": "grabber"})
                self.emit_event("toast", cli_toast)

        for u in (
            sorted(
                urls,
                key=lambda item_u: classify_host_speed(
                    item_u,
                    is_debrid=bool(
                        debrid_provider != "none"
                        and debrid_api_key.strip()
                        and is_debrid_only_host(item_u)
                    ),
                )[0],
            )
            if len(urls) > 1
            else urls
        ):
            try:
                self._analyzer_pool.submit(analyze_one, u)
            except RuntimeError:
                # Pool already shut down (app closing / restarting): release the reserved analyzing slot
                with self._grab_lock:
                    self._analyzing_count = max(0, self._analyzing_count - 1)
        return len(urls)

    def _apply_grabbed_format(self, g: GrabbedItem, fmt: str) -> None:
        unavailable = {f["id"] for f in g.formats if f.get("available") is False}
        if fmt in unavailable:
            fmt = "best"
        g.selected_format = fmt
        if g.media_streams or g.audio_streams:
            resolve_grabbed_media_selection(g)
            return
        if g.size_by_format.get(fmt):
            g.size_bytes = g.size_by_format[fmt]
        if fmt == "audio_mp3":
            g.category = "audio"
            g.filename = replace_media_ext(g.filename, ".mp3")
        elif fmt == "audio_flac":
            g.category = "audio"
            g.filename = replace_media_ext(g.filename, ".flac")
        elif g.engine == "ytdlp":
            g.category = "video"
            if Path(g.filename).suffix.lower() in (".mp3", ".flac"):
                g.filename = replace_media_ext(g.filename, ".mp4")

    def _grabbed_to_download_item(self, g: GrabbedItem) -> DownloadItem:
        q_label = QUALITY_LABELS.get(g.selected_format, "Original")
        is_debrid = (
            g.speed_tier == "debrid"
            or g.package_name.startswith("Debrid (")
            or any(f.get("label") == "Debrid Direct" for f in (g.formats or []))
        )
        if is_debrid:
            q_label = "Debrid Direct"
        elif g.engine == "http":
            q_label = "Direct"
        elif g.engine == "mega":
            q_label = "MEGA"
        elif g.engine == "torrent":
            q_label = "Torrent"
        elif g.engine == "ftp":
            q_label = "FTP"
        elif g.engine == "data":
            q_label = "Data URI"
        elif g.engine == "ytdlp" and g.selected_codec not in ("", "auto") and not g.selected_format.startswith("audio_"):
            codec_lbl = {"av01": "AV1", "vp9": "VP9", "avc1": "H.264", "hevc": "HEVC"}.get(
                g.selected_codec, g.selected_codec.upper()
            )
            q_label = f"{q_label} • {codec_lbl}"
        eff_container = g.selected_container
        if eff_container == "auto" and g.engine == "ytdlp":
            ext_hint = Path(g.filename).suffix.lstrip(".").lower()
            if ext_hint in ("mp4", "webm", "mkv"):
                eff_container = ext_hint
        bypass_debrid = bool(getattr(self.settings, "proxy_bypass_debrid", True))
        eff_route_id = (
            "direct"
            if (is_debrid and bypass_debrid)
            else (str(getattr(g, "route_id", "direct") or "direct").strip() or "direct")
        )
        eff_route_label = (
            ""
            if eff_route_id == "direct"
            else _sanitize_route_label(str(getattr(g, "route_label", "") or ""))
        )
        return DownloadItem(
            url=g.url,
            resolved_url=g.resolved_url if g.engine == "mega" else (g.resolved_url or g.url),
            filename=g.filename,
            package_name=g.package_name,
            save_dir=g.save_dir or self.settings.download_dir,
            engine=g.engine,
            format_id=g.selected_format,
            quality_label=q_label,
            category=g.category,
            thumbnail=g.thumbnail,
            total_bytes=g.size_bytes,
            supports_range=g.supports_range,
            auto_extract=self.settings.auto_extract,
            status="queued",
            bitrate_kbps=g.bitrate_kbps,
            is_live=g.is_live,
            live_from_start=g.live_from_start,
            container=eff_container,
            codec=g.selected_codec,
            ydl_format_spec=g.resolved_format_spec,
            extra_headers=dict(g.extra_headers or {}),
            host_key="" if is_debrid else g.host_key,
            route_id=eff_route_id,
            route_label=eff_route_label,
        )

    def _update_grabbed_item(self, item_id: str, payload: dict[str, Any]) -> None:
        with self._grab_lock:
            for g in self._grabbed:
                if g.id == item_id:
                    if "selected" in payload:
                        g.selected = bool(payload["selected"])
                    if "filename" in payload and str(payload["filename"]).strip():
                        g.filename = sanitize_filename(
                            str(payload["filename"]).strip(),
                            g.filename,
                            unquote_name=False,
                        )
                    if "save_dir" in payload and str(payload["save_dir"]).strip():
                        g.save_dir = str(payload["save_dir"]).strip()
                    if "live_from_start" in payload:
                        g.live_from_start = bool(payload["live_from_start"])
                    media_changed = False
                    changed_field = ""
                    if "selected_container" in payload:
                        g.selected_container = str(payload["selected_container"] or "auto")
                        media_changed = True
                        changed_field = "container"
                    if "selected_codec" in payload:
                        g.selected_codec = str(payload["selected_codec"] or "auto")
                        media_changed = True
                        changed_field = "codec"
                    if "selected_format" in payload:
                        g.selected_format = str(payload["selected_format"] or "best")
                        media_changed = True
                        changed_field = changed_field or "format"
                    if media_changed:
                        if g.media_streams:
                            resolve_grabbed_media_selection(g, changed_field=changed_field)
                        elif "selected_format" in payload:
                            self._apply_grabbed_format(g, g.selected_format)
                    break
        self._emit_grabber()

    def start_grabbed_items(self, ids: list[str] | None = None) -> int:
        to_start: list[DownloadItem] = []
        id_set = set(ids) if ids is not None else None
        active_dl_keys: set[tuple[str, str]] = set()
        try:
            snap_now = self.downloader.get_snapshot()
            for ex in (snap_now.get("downloads") or snap_now.get("items") or []) if isinstance(snap_now, dict) else []:
                if (
                    isinstance(ex, dict)
                    and ex.get("engine") != "torrent"
                    and ex.get("status") in ("queued", "downloading", "paused", "extracting")
                ):
                    active_dl_keys.add((str(ex.get("url") or ""), str(ex.get("filename") or "").lower()))
        except Exception:
            pass
        skipped_dups = 0
        with self._grab_lock:
            remaining: list[GrabbedItem] = []
            for g in self._grabbed:
                should_take = (g.id in id_set) if id_set is not None else g.selected
                if should_take and g.status != "error":
                    cand_dl = self._grabbed_to_download_item(g)
                    ckey = (cand_dl.url, (cand_dl.filename or "").lower())
                    if cand_dl.engine != "torrent" and ckey in active_dl_keys:
                        skipped_dups += 1
                        continue
                    to_start.append(cand_dl)
                    active_dl_keys.add(ckey)
                else:
                    remaining.append(g)
            self._grabbed = remaining

        if to_start:
            self.downloader.enqueue_items(to_start)
        elif skipped_dups:
            self.emit_event(
                "toast",
                {
                    "type": "info",
                    "title": "Already in Queue",
                    "message": "Selected transfer is already active or queued in Downloads.",
                },
            )
        self._emit_grabber()
        return len(to_start)

    def _auto_open_capture_if_idle(self, url: str, save_dir: str, grabbed_id: str, error_text: str = "") -> None:
        from .web_capture import should_use_hidden_first

        cm = getattr(self.window, "capture_manager", None)
        if cm is not None and not cm.is_window_open():
            try:
                route_spec, chromium_ep = self._select_capture_route(
                    url,
                    grabbed_id=grabbed_id,
                    reset_rotation_state=True,
                )
            except Exception as exc:
                self.emit_event(
                    "toast",
                    {
                        "type": "warning",
                        "title": "Capture Proxy Unavailable",
                        "message": self._redact_bridge_error(str(exc)),
                    },
                )
                return
            cm.open_url(
                url,
                save_dir=save_dir,
                grabbed_id=grabbed_id,
                hidden_first=should_use_hidden_first(url, error_text),
                route_spec=route_spec,
                proxy_manager=self._proxy_mgr,
                chromium_proxy_endpoint=chromium_ep,
            )

    def on_capture_cooldown(
        self,
        session_snapshot: dict[str, Any],
        host_key: str,
        wait_seconds: int,
        message: str,
    ) -> None:
        """Record per-route host cooldown from capture browser and auto-rotate up to 3 proxy routes."""
        if getattr(self, "_shutting_down", False):
            return
        snap = session_snapshot if isinstance(session_snapshot, dict) else {}
        orig_url = str(snap.get("orig_url") or snap.get("current_url") or "").strip()
        save_dir = str(snap.get("save_dir") or self.settings.download_dir)
        grabbed_id = str(snap.get("grabbed_id") or "")
        replace_dl_id = str(snap.get("replace_download_id") or "")
        route_id = str(snap.get("route_id") or "direct").strip() or "direct"
        skip_preintercept = bool(snap.get("skip_preintercept", False))
        unwrap_mode_snap = bool(snap.get("unwrap_mode", False))
        eff_hk = (host_key or host_key_from_url(orig_url) or "").strip().lower()
        wait_s = max(1, int(wait_seconds or 1800))
        clean_msg = self._redact_bridge_error(str(message or "Host free download cooldown active"))[:220]

        rot_key = grabbed_id or replace_dl_id or orig_url or eff_hk
        with self._capture_rot_lock:
            cooled = self._capture_cooled_routes.get(rot_key)
            if cooled is not None and route_id in cooled:
                # Duplicate cooldown notification from the same route (e.g. popup + primary frame)
                return
            if cooled is None:
                if len(self._capture_cooled_routes) >= 128:
                    self._capture_cooled_routes.pop(next(iter(self._capture_cooled_routes)), None)
                cooled = set()
                self._capture_cooled_routes[rot_key] = cooled
            cooled.add(route_id)

        reset_ts = 0.0
        if eff_hk:
            try:
                reset_ts = self.downloader.quotas.set_cooldown(
                    eff_hk,
                    wait_s,
                    reason=clean_msg,
                    exact=True,
                    route_id=route_id,
                )
            except TypeError:
                reset_ts = self.downloader.quotas.set_cooldown(
                    eff_hk,
                    wait_s,
                    reason=clean_msg,
                    exact=True,
                )

        tried_routes: set[str]
        rot_count = 0
        with self._capture_rot_lock:
            prev_tried, prev_count = self._capture_rot_state.get(rot_key, (set(), 0))
            tried_routes = set(prev_tried)
            tried_routes.add(route_id)
            rot_count = int(prev_count)
            if len(self._capture_rot_state) >= 128 and rot_key not in self._capture_rot_state:
                self._capture_rot_state.pop(next(iter(self._capture_rot_state)), None)
            self._capture_rot_state[rot_key] = (tried_routes, rot_count)

        pm = self._proxy_mgr
        next_route: RouteSpec | None = None
        cap_tried_routes = set(tried_routes) | set(DUAL_STACK_DIRECT_IDS)
        cd_mode = str(getattr(self.settings, "proxy_mode", "off") or "off").strip().lower()
        strict_proxy = cd_mode == "always_proxy"
        can_rotate = (
            rot_count < 3
            and bool(orig_url)
            and (bool(getattr(self.settings, "proxy_capture_affinity", True)) or strict_proxy)
            and cd_mode != "off"
            and pm.has_alternate_route(
                self.settings,
                eff_hk,
                cap_tried_routes,
                url=orig_url,
                is_debrid=self._is_debrid_cdn_url(orig_url),
            )
        )
        next_ep: tuple[str, str, str] | None = None
        last_ep_err = ""
        if can_rotate:
            local_excluded = set(cap_tried_routes)
            for _attempt in range(8):
                try:
                    cand = pm.select_route(
                        self.settings,
                        host_key=eff_hk,
                        url=orig_url,
                        is_debrid=self._is_debrid_cdn_url(orig_url),
                        exclude_routes=local_excluded,
                        allow_direct_fallback=(False if (strict_proxy or "direct" in local_excluded) else None),
                        allow_dns_lookup=False,
                    )
                except NoHealthyProxyError:
                    break
                if cand.route_id in local_excluded or (
                    cand.is_direct and ("direct" in local_excluded or strict_proxy)
                ):
                    break
                if not cand.is_direct and cand.proxy_url:
                    try:
                        next_ep = pm.ensure_chromium_proxy_endpoint(cand)
                        next_route = cand
                        break
                    except Exception as exc:
                        last_ep_err = self._redact_bridge_error(str(exc), extra_route=cand)[:200]
                        local_excluded.add(cand.route_id)
                        next_route = None
                        next_ep = None
                        continue
                next_route = cand
                next_ep = None
                break
            if next_route is None and last_ep_err:
                clean_msg = f"{clean_msg} (proxy setup failed: {last_ep_err})"[:220]

        if next_route is not None:
            with self._capture_rot_lock:
                cur_tried, cur_cnt = self._capture_rot_state.get(rot_key, (tried_routes, rot_count))
                updated_tried = set(cur_tried)
                updated_tried.add(next_route.route_id)
                self._capture_rot_state[rot_key] = (updated_tried, int(cur_cnt) + 1)

            next_label = (
                "Direct"
                if next_route.is_direct
                else (_sanitize_route_label(next_route.label) or _sanitize_route_label(next_route.redacted_url) or "Proxy")
            )
            if grabbed_id:
                with self._grab_lock:
                    mg = next((g for g in self._grabbed if g.id == grabbed_id), None)
                    if mg is not None:
                        mg.route_id = next_route.route_id
                        mg.route_label = "" if next_route.is_direct else _sanitize_route_label(next_route.label)
                self._emit_grabber(immediate=True)
            self._emit_downloads_update()
            self.emit_event(
                "toast",
                {
                    "type": "info",
                    "title": "Rotating Capture Proxy",
                    "message": f"{(eff_hk or 'HOST').upper()} cooldown — switching browser capture to {next_label}",
                },
            )

            def _reopen_rotated(nr: RouteSpec = next_route, nep: tuple[str, str, str] | None = next_ep) -> bool:
                from .web_capture import should_use_hidden_first

                rot_hidden = (not skip_preintercept) and should_use_hidden_first(orig_url)
                if hasattr(self.window, "open_capture_window"):
                    try:
                        self.window.open_capture_window(
                            orig_url,
                            save_dir=save_dir,
                            grabbed_id=grabbed_id,
                            replace_download_id=replace_dl_id,
                            hidden_first=rot_hidden,
                            unwrap_mode=unwrap_mode_snap,
                            skip_preintercept=skip_preintercept,
                            route_spec=nr,
                            chromium_proxy_endpoint=nep,
                        )
                        return False
                    except TypeError:
                        pass
                cm = getattr(self.window, "capture_manager", None)
                if cm is not None:
                    cm.open_url(
                        orig_url,
                        save_dir=save_dir,
                        grabbed_id=grabbed_id,
                        replace_download_id=replace_dl_id,
                        hidden_first=rot_hidden,
                        unwrap_mode=unwrap_mode_snap,
                        skip_preintercept=skip_preintercept,
                        route_spec=nr,
                        proxy_manager=pm,
                        chromium_proxy_endpoint=nep,
                    )
                return False

            self._run_on_ui(_reopen_rotated)
            return

        with self._capture_rot_lock:
            self._capture_rot_state.pop(rot_key, None)
            self._capture_cooled_routes.pop(rot_key, None)

        if grabbed_id:
            with self._grab_lock:
                mg = next((g for g in self._grabbed if g.id == grabbed_id), None)
                if mg is not None:
                    mg.status = "error"
                    mg.selected = False
                    mg.error = f"{(eff_hk or 'Host').capitalize()} cooldown: {clean_msg}"
            self._emit_grabber(immediate=True)
        if replace_dl_id:
            earliest_ts = reset_ts
            if eff_hk and hasattr(self.downloader, "quotas") and hasattr(self.downloader.quotas, "get_earliest_cooldown"):
                try:
                    cand_ids = pm.candidate_route_ids(
                        self.settings,
                        eff_hk,
                        url=orig_url,
                        is_debrid=self._is_debrid_cdn_url(orig_url),
                    )
                    earliest_ts = self.downloader.quotas.get_earliest_cooldown(eff_hk, cand_ids) or reset_ts
                except Exception:
                    earliest_ts = reset_ts
            rec_cd_fn = getattr(self.downloader, "record_capture_cooldown", None)
            if callable(rec_cd_fn):
                rec_cd_fn(
                    replace_dl_id,
                    host_key=eff_hk,
                    quota_reset_at=earliest_ts,
                    error=clean_msg,
                )
        self._emit_downloads_update()

        cm = getattr(self.window, "capture_manager", None)
        if cm is not None:
            self._run_on_ui(lambda: cm.close_window(force=False))

        wait_disp = f"{max(1, round(wait_s / 60))}m" if wait_s >= 60 else f"{wait_s}s"
        self.emit_event(
            "toast",
            {
                "type": "warning",
                "title": f"{(eff_hk or 'Host').upper()} Cooldown Active",
                "message": f"{clean_msg} ({wait_disp}) — no alternate proxy route available.",
            },
        )

    def on_capture_unwrapped(self, grabbed_id: str, final_url: str) -> None:
        """Replace an interactive ad-shortener card with the newly unwrapped destination URL."""
        saved_dir = ""
        if grabbed_id:
            with self._grab_lock:
                for g in self._grabbed:
                    if g.id == grabbed_id:
                        saved_dir = g.save_dir
                        break
                self._grabbed = [g for g in self._grabbed if g.id != grabbed_id]
            self._emit_grabber(immediate=True)
        self.emit_event(
            "toast",
            {
                "type": "success",
                "title": "Redirect Unwrapped",
                "message": "Found final destination link — analyzing now.",
            },
        )
        self.grab_links_from_text(
            final_url,
            source="capture_unwrap",
            default_save_dir=saved_dir,
        )

    def on_capture_completed(self, grabbed_id: str = "", replace_download_id: str = "", orig_url: str = "") -> None:
        """Clean up superseded error card / failed download after in-app capture succeeds."""
        rot_lock = getattr(self, "_capture_rot_lock", None)
        if rot_lock is not None:
            with rot_lock:
                for rk in (grabbed_id, replace_download_id, orig_url):
                    if rk:
                        self._capture_rot_state.pop(rk, None)
                        self._capture_cooled_routes.pop(rk, None)
        if grabbed_id:
            with self._grab_lock:
                self._grabbed = [g for g in self._grabbed if g.id != grabbed_id]
            self._emit_grabber(immediate=True)
        if replace_download_id:
            self.downloader.remove(replace_download_id, delete_file=False)
        self.emit_event("navigate_view", {"view": "downloads"})

    def _emit_grabber_now(self) -> None:
        with self._grab_lock:
            if self._grab_emit_timer is not None:
                self._grab_emit_timer.cancel()
                self._grab_emit_timer = None
            payload = {
                "grabbed": [g.to_dict(for_ui=True) for g in self._grabbed],
                "analyzing_count": self._analyzing_count,
            }
            # Emit while holding _grab_lock so GLib.idle_add ordering matches state mutation order
            self.emit_event("grabber_updated", payload)

    def _emit_grabber(self, *, immediate: bool = True) -> None:
        if getattr(self, "_shutting_down", False):
            return
        if immediate:
            self._emit_grabber_now()
            return
        with self._grab_lock:
            if self._analyzing_count <= 0:
                self._emit_grabber_now()
                return
            if self._grab_emit_timer is None:
                t = threading.Timer(0.075, self._emit_grabber_now)
                t.daemon = True
                self._grab_emit_timer = t
                t.start()
