# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""LinkGrabber analysis, staging, editing, deduplication, and batch-start mixin for Bridge."""

from __future__ import annotations

import base64
import os
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlparse

from ..cookies import prepare as prepare_cookies
from ..debrid import is_debrid_cdn_url, is_debrid_only_host
from ..fs_io import _win_long_fs_path
from ..link_analyzer import (
    analyze_url,
    classify_host_speed,
    extract_urls,
    replace_media_ext,
    resolve_grabbed_media_selection,
    unwrap_static_redirects,
)
from ..models import DownloadItem, GrabbedItem, _sanitize_route_label
from ..net_utils import callable_accepts_kwarg, sanitize_filename
from ..proxy_manager import NoHealthyProxyError, RouteSpec
from ..quotas import host_key_from_url
from ..torrent_engine import analyze_torrent_source
from ..window_common import (
    MAX_TEXT_IMPORT_BYTES,
    MAX_TORRENT_IMPORT_BYTES,
    UNSUPPORTED_IMPORT_BINARY_EXTS as _UNSUPPORTED_IMPORT_BINARY_EXTS,
    decode_bounded_torrent_b64,
    decode_imported_link_bytes as _decode_imported_link_bytes,
)
from . import QUALITY_LABELS, _br_attr, _rpc_action, _validate_bounded_link_text

_ORIG_PREPARE_COOKIES = prepare_cookies
_ORIG_IS_DEBRID_CDN_URL = is_debrid_cdn_url
_ORIG_IS_DEBRID_ONLY_HOST = is_debrid_only_host
_ORIG_ANALYZE_URL = analyze_url
_ORIG_CLASSIFY_HOST_SPEED = classify_host_speed
_ORIG_EXTRACT_URLS = extract_urls
_ORIG_REPLACE_MEDIA_EXT = replace_media_ext
_ORIG_RESOLVE_MEDIA_SEL = resolve_grabbed_media_selection
_ORIG_UNWRAP_STATIC = unwrap_static_redirects
_ORIG_SANITIZE_FILENAME = sanitize_filename
_ORIG_HOST_KEY_FROM_URL = host_key_from_url
_ORIG_ANALYZE_TORRENT_SOURCE = analyze_torrent_source


class BridgeGrabberMixin:
    """LinkGrabber analysis workers, staged-item editing, duplicate detection, and RPC handlers."""

    def _call_decode_torrent_b64(self: Any, b64_raw: str) -> bytes:
        br_mod = sys.modules.get("aether_dl.bridge")
        fn = getattr(br_mod, "_decode_bounded_torrent_b64", None) if br_mod is not None else None
        if callable(fn):
            return fn(b64_raw)
        return decode_bounded_torrent_b64(b64_raw, b64decode_fn=base64.b64decode)

    def _is_grabbed_debrid_item(self: Any, g: GrabbedItem) -> bool:
        if g.status == "error":
            return self._is_debrid_cdn_url(g.resolved_url or "")
        return (
            g.speed_tier == "debrid"
            or g.package_name.startswith("Debrid (")
            or any(f.get("label") == "Debrid Direct" for f in (g.formats or []))
            or self._is_debrid_cdn_url(g.resolved_url or g.url)
        )

    def _handle_imported_file(self: Any, req_id: str | None, content: str | None, fname: str | None) -> None:
        if content is None:
            self._reply(req_id, True, {"count": 0, "cancelled": True})
            return
        if content.startswith("__FILE_PATH__:"):
            p = Path(content[len("__FILE_PATH__:") :])
            fs_p = _win_long_fs_path(p)
            try:
                if not os.path.isfile(fs_p):
                    self._reply(req_id, False, error="Selected file could not be read.")
                    return
                size = os.stat(fs_p).st_size
                ext_low = p.suffix.lower()
                if ext_low == ".torrent":
                    if size > MAX_TORRENT_IMPORT_BYTES:
                        self._reply(req_id, False, error="Torrent file exceeds 32 MB limit.")
                        return
                    with open(fs_p, "rb") as fh:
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
                    with open(fs_p, "rb") as fh:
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
                raw = self._call_decode_torrent_b64(b64_payload)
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
        self: Any,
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

    @_rpc_action("grab_links")
    def _rpc_grab_links(self: Any, payload: dict[str, Any]) -> Any:
        raw_text = _validate_bounded_link_text(str(payload.get("text") or ""))
        source = str(payload.get("source") or "manual")
        count = self.grab_links_from_text(raw_text, source=source)
        return {"count": count}

    @_rpc_action("grab_torrent_b64")
    def _rpc_grab_torrent_b64(self: Any, payload: dict[str, Any]) -> Any:
        b64 = str(payload.get("data") or "")
        fname = str(payload.get("filename") or "download.torrent")
        raw = self._call_decode_torrent_b64(b64)
        count = self.grab_torrent_bytes(raw, fname)
        return {"count": count}

    @_rpc_action("instant_download")
    def _rpc_instant_download(self: Any, payload: dict[str, Any]) -> Any:
        raw_text = _validate_bounded_link_text(str(payload.get("text") or ""))
        count = self.grab_links_from_text(raw_text, source="instant", instant=True)
        return {"count": count}

    @_rpc_action("grabber_start_selected")
    def _rpc_grabber_start_selected(self: Any, payload: dict[str, Any]) -> Any:
        ids = payload.get("ids")
        started = self.start_grabbed_items(ids if isinstance(ids, list) else None)
        return {"started": started}

    @_rpc_action("grabber_set_all_format")
    def _rpc_grabber_set_all_format(self: Any, payload: dict[str, Any]) -> Any:
        fmt = str(payload.get("selected_format") or "best")
        with self._grab_lock:
            for g in self._grabbed:
                if g.engine == "ytdlp":
                    self._apply_grabbed_format(g, fmt)
        self._emit_grabber()
        return {"ok": True}

    @_rpc_action("grabber_set_all_dir")
    def _rpc_grabber_set_all_dir(self: Any, payload: dict[str, Any]) -> Any:
        new_dir = str(payload.get("save_dir") or "").strip()
        if new_dir:
            with self._grab_lock:
                for g in self._grabbed:
                    g.save_dir = new_dir
            self._emit_grabber()
        return {"ok": True}

    @_rpc_action("grabber_set_package_dir")
    def _rpc_grabber_set_package_dir(self: Any, payload: dict[str, Any]) -> Any:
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

    @_rpc_action("grabber_toggle_package")
    def _rpc_grabber_toggle_package(self: Any, payload: dict[str, Any]) -> Any:
        pkg = str(payload.get("package_name") or "")
        selected = bool(payload.get("selected", True))
        with self._grab_lock:
            for g in self._grabbed:
                if (g.package_name or "Grabbed Links") == pkg and g.status != "error":
                    g.selected = selected
        self._emit_grabber()
        return {"ok": True}

    @_rpc_action("grabber_update_item")
    def _rpc_grabber_update_item(self: Any, payload: dict[str, Any]) -> Any:
        item_id = str(payload.get("id") or "")
        self._update_grabbed_item(item_id, payload)
        return {"ok": True}

    @_rpc_action("grabber_set_selected_batch")
    def _rpc_grabber_set_selected_batch(self: Any, payload: dict[str, Any]) -> Any:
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

    @_rpc_action("grabber_remove")
    def _rpc_grabber_remove(self: Any, payload: dict[str, Any]) -> Any:
        item_id = str(payload.get("id") or "")
        with self._grab_lock:
            self._grabbed = [g for g in self._grabbed if g.id != item_id]
        self._emit_grabber()
        return {"ok": True}

    @_rpc_action("grabber_remove_package")
    def _rpc_grabber_remove_package(self: Any, payload: dict[str, Any]) -> Any:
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

    @_rpc_action("grabber_clear_errors")
    def _rpc_grabber_clear_errors(self: Any, payload: dict[str, Any]) -> Any:
        with self._grab_lock:
            before = len(self._grabbed)
            self._grabbed = [g for g in self._grabbed if g.status != "error"]
            removed = before - len(self._grabbed)
        if removed:
            self._emit_grabber()
        return {"ok": True, "removed": removed}

    @_rpc_action("grabber_retry_item")
    def _rpc_grabber_retry_item(self: Any, payload: dict[str, Any]) -> Any:
        extract_fn = _br_attr("extract_urls", extract_urls, _ORIG_EXTRACT_URLS)
        item_id = str(payload.get("id") or "")
        target_url = ""
        save_dir_hint = ""
        with self._grab_lock:
            for idx, g in enumerate(self._grabbed):
                if g.id == item_id:
                    if extract_fn(g.url):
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

    @_rpc_action("grabber_retry_failed")
    def _rpc_grabber_retry_failed(self: Any, payload: dict[str, Any]) -> Any:
        extract_fn = _br_attr("extract_urls", extract_urls, _ORIG_EXTRACT_URLS)
        retry_entries: list[tuple[str, str]] = []
        with self._grab_lock:
            kept: list[GrabbedItem] = []
            for g in self._grabbed:
                if g.status == "error" and g.url and extract_fn(g.url):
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

    @_rpc_action("grabber_clear")
    def _rpc_grabber_clear(self: Any, payload: dict[str, Any]) -> Any:
        with self._grab_lock:
            self._grab_generation += 1
            self._grabbed.clear()
            by_gen = getattr(self, "_analyzing_by_gen", None)
            if isinstance(by_gen, dict):
                self._analyzing_count = by_gen.get(self._grab_generation, 0)
            else:
                self._analyzing_count = 0
        self._emit_grabber()
        return {"ok": True}

    @_rpc_action("grabber_sort_fastest")
    def _rpc_grabber_sort_fastest(self: Any, payload: dict[str, Any]) -> Any:
        classify_fn = _br_attr("classify_host_speed", classify_host_speed, _ORIG_CLASSIFY_HOST_SPEED)
        with self._grab_lock:
            self._grabbed.sort(
                key=lambda g: (
                    1 if g.status == "error" else 0,
                    classify_fn(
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

    @_rpc_action("grabber_toggle_all")
    def _rpc_grabber_toggle_all(self: Any, payload: dict[str, Any]) -> Any:
        selected = bool(payload.get("selected", True))
        with self._grab_lock:
            for g in self._grabbed:
                if g.status != "error":
                    g.selected = selected
        self._emit_grabber()
        return {"ok": True}

    def grab_torrent_bytes(self: Any, raw_bytes: bytes, source_name: str = "download.torrent") -> int:
        """Analyze a dropped or selected .torrent binary file into LinkGrabber."""
        torrent_fn = _br_attr("analyze_torrent_source", analyze_torrent_source, _ORIG_ANALYZE_TORRENT_SOURCE)
        items = torrent_fn(source_name, raw_bytes=raw_bytes)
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
        self: Any,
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
        extract_fn = _br_attr("extract_urls", extract_urls, _ORIG_EXTRACT_URLS)
        urls = extract_fn(raw_text)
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

        with self._settings_lock:
            deep_scan = self.settings.deep_page_scan
            def_quality = self.settings.default_quality
            auto_direct = self.settings.auto_start_direct
            auto_open_cap = bool(getattr(self.settings, "auto_open_capture", False))
            cookies_browser = self.settings.cookies_browser
            cookies_file = self.settings.cookies_file
            debrid_provider = self.settings.debrid_provider
            debrid_api_key = self.settings.debrid_api_key
            target_save_dir = default_save_dir or self.settings.download_dir
            snap_proxy_mode = str(getattr(self.settings, "proxy_mode", "off") or "off")
            snap_bypass_debrid = bool(getattr(self.settings, "proxy_bypass_debrid", True))
            snap_dual_stack_failover = bool(getattr(self.settings, "dual_stack_failover", True))
            snap_proxy_hosts_filter = str(getattr(self.settings, "proxy_hosts_filter", "") or "")
            snap_has_debrid = bool(
                str(debrid_provider or "none").strip().lower() != "none"
                and str(debrid_api_key or "").strip()
            )
            settings_snap = SimpleNamespace(
                proxy_mode=snap_proxy_mode,
                proxy_bypass_debrid=snap_bypass_debrid,
                dual_stack_failover=snap_dual_stack_failover,
                proxy_hosts_filter=snap_proxy_hosts_filter,
                auto_open_capture=auto_open_cap,
            )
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
            grab_gen = self._grab_generation
            by_gen = getattr(self, "_analyzing_by_gen", None)
            if not isinstance(by_gen, dict):
                by_gen = {}
                self._analyzing_by_gen = by_gen
            by_gen[grab_gen] = by_gen.get(grab_gen, 0) + len(urls)
            self._analyzing_count = by_gen.get(self._grab_generation, 0)
        self._emit_grabber(immediate=True)

        analyze_fn = _br_attr("analyze_url", analyze_url, _ORIG_ANALYZE_URL)
        prepare_ck_fn = _br_attr("prepare_cookies", prepare_cookies, _ORIG_PREPARE_COOKIES)
        unwrap_fn = _br_attr("unwrap_static_redirects", unwrap_static_redirects, _ORIG_UNWRAP_STATIC)
        hk_fn = _br_attr("host_key_from_url", host_key_from_url, _ORIG_HOST_KEY_FROM_URL)
        debrid_only_fn = _br_attr("is_debrid_only_host", is_debrid_only_host, _ORIG_IS_DEBRID_ONLY_HOST)
        debrid_cdn_fn = _br_attr("is_debrid_cdn_url", is_debrid_cdn_url, _ORIG_IS_DEBRID_CDN_URL)
        classify_fn = _br_attr("classify_host_speed", classify_host_speed, _ORIG_CLASSIFY_HOST_SPEED)

        def analyze_one(target_url: str) -> None:
            direct_enqueue: list[DownloadItem] = []
            auto_started_direct = False
            staged_error_without_capture = False
            selected_route = RouteSpec.direct()
            no_healthy_proxy_exc: NoHealthyProxyError | None = None
            bypass_debrid = snap_bypass_debrid
            try:
                route_url = unwrap_fn(target_url)
                is_ftp_scheme = route_url.lower().startswith(("ftp://", "ftps://"))
                is_non_proxy_scheme = route_url.lower().startswith(("magnet:", "ftp://", "ftps://", "data:"))
                target_hk = "" if is_non_proxy_scheme else hk_fn(route_url)
                cur_pmode = snap_proxy_mode
                if is_ftp_scheme and cur_pmode == "always_proxy" and self._proxy_mgr.is_always_proxy_required(
                    settings_snap, url=route_url
                ):
                    raise NoHealthyProxyError(
                        "Always-Proxy mode blocks direct FTP/FTPS connections to prevent real-IP leaks. "
                        "Switch Proxy Mode to Auto-Rotate or Off, or exclude this host in Proxy Hosts Filter."
                    )
                use_ds_off = (
                    not is_non_proxy_scheme
                    and cur_pmode == "off"
                    and snap_dual_stack_failover
                    and bool(target_hk)
                    and self.downloader.quotas.get_active_cooldown(target_hk, "direct") > time.time()
                )
                if (not is_non_proxy_scheme) and (cur_pmode != "off" or use_ds_off):
                    is_debrid_cand = bool(
                        snap_has_debrid
                        and (debrid_only_fn(route_url) or debrid_cdn_fn(route_url))
                    )
                    try:
                        selected_route = self._proxy_mgr.select_route(
                            settings_snap,
                            host_key=target_hk,
                            url=route_url,
                            is_debrid=is_debrid_cand,
                        )
                    except NoHealthyProxyError as nhp_exc:
                        if snap_has_debrid and bypass_debrid:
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
                        ck = prepare_ck_fn(cookies_browser, cookies_file)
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
                    if callable_accepts_kwarg(analyze_fn, "proxy_url"):
                        route_extra_kw["proxy_url"] = selected_route.proxy_url
                    elif cur_pmode == "always_proxy":
                        raise NoHealthyProxyError("Link analyzer cannot honor the Always-Proxy route; refusing a direct retry.")
                if getattr(selected_route, "local_address", "") and callable_accepts_kwarg(analyze_fn, "local_address"):
                    route_extra_kw["local_address"] = selected_route.local_address
                always_proxy_active = cur_pmode == "always_proxy" and self._proxy_mgr.is_always_proxy_required(
                    settings_snap, url=route_url
                )
                policy_kw: dict[str, Any] = {}
                if callable_accepts_kwarg(analyze_fn, "proxy_bypass_debrid"):
                    policy_kw["proxy_bypass_debrid"] = bypass_debrid
                if no_healthy_proxy_exc is not None and callable_accepts_kwarg(analyze_fn, "debrid_only"):
                    policy_kw["debrid_only"] = True
                if (
                    cur_pmode == "always_proxy"
                    and not selected_route.proxy_url
                    and callable_accepts_kwarg(analyze_fn, "allow_magnet_cache")
                ):
                    policy_kw["allow_magnet_cache"] = False
                if always_proxy_active and callable_accepts_kwarg(analyze_fn, "allow_direct_ftp"):
                    policy_kw["allow_direct_ftp"] = False
                if (
                    cur_pmode == "always_proxy"
                    and not selected_route.proxy_url
                    and callable_accepts_kwarg(analyze_fn, "proxy_required_check")
                ):
                    pm_ref, s_ref = self._proxy_mgr, settings_snap
                    has_deb = snap_has_debrid
                    policy_kw["proxy_required_check"] = lambda u: (
                        pm_ref.is_always_proxy_required(s_ref, url=u)
                        and not (bypass_debrid and has_deb and (debrid_only_fn(u) or debrid_cdn_fn(u)))
                    )
                eff_analyze_url = route_url if no_healthy_proxy_exc is not None else target_url
                found = analyze_fn(eff_analyze_url, **analyze_kwargs, **route_extra_kw, **policy_kw)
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
                    and (instant or settings_snap.auto_open_capture)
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
                is_stale_gen = False
                with self._grab_lock:
                    by_gen_fin = getattr(self, "_analyzing_by_gen", None)
                    if isinstance(by_gen_fin, dict):
                        rem_gen = max(0, by_gen_fin.get(grab_gen, 0) - 1)
                        if rem_gen > 0:
                            by_gen_fin[grab_gen] = rem_gen
                        else:
                            by_gen_fin.pop(grab_gen, None)
                        self._analyzing_count = by_gen_fin.get(self._grab_generation, 0)
                    else:
                        self._analyzing_count = max(0, self._analyzing_count - 1)
                    remaining_analyzing = self._analyzing_count
                    is_stale_gen = self._grab_generation != grab_gen
                    if is_stale_gen:
                        direct_enqueue.clear()
                if not getattr(self, "_shutting_down", False) and not is_stale_gen:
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
                key=lambda item_u: classify_fn(
                    item_u,
                    is_debrid=bool(
                        debrid_provider != "none"
                        and debrid_api_key.strip()
                        and debrid_only_fn(item_u)
                    ),
                )[0],
            )
            if len(urls) > 1
            else urls
        ):
            try:
                self._analyzer_pool.submit(analyze_one, u)
            except RuntimeError:
                with self._grab_lock:
                    by_gen_err = getattr(self, "_analyzing_by_gen", None)
                    if isinstance(by_gen_err, dict):
                        rem_g = max(0, by_gen_err.get(grab_gen, 0) - 1)
                        if rem_g > 0:
                            by_gen_err[grab_gen] = rem_g
                        else:
                            by_gen_err.pop(grab_gen, None)
                        self._analyzing_count = by_gen_err.get(self._grab_generation, 0)
                    else:
                        self._analyzing_count = max(0, self._analyzing_count - 1)
        return len(urls)

    def _apply_grabbed_format(self: Any, g: GrabbedItem, fmt: str) -> None:
        resolve_media_fn = _br_attr(
            "resolve_grabbed_media_selection", resolve_grabbed_media_selection, _ORIG_RESOLVE_MEDIA_SEL
        )
        replace_ext_fn = _br_attr("replace_media_ext", replace_media_ext, _ORIG_REPLACE_MEDIA_EXT)
        unavailable = {f["id"] for f in g.formats if f.get("available") is False}
        if fmt in unavailable:
            fmt = "best"
        g.selected_format = fmt
        if g.media_streams or g.audio_streams:
            resolve_media_fn(g)
            return
        if g.size_by_format.get(fmt):
            g.size_bytes = g.size_by_format[fmt]
        if fmt == "audio_mp3":
            g.category = "audio"
            g.filename = replace_ext_fn(g.filename, ".mp3")
        elif fmt == "audio_flac":
            g.category = "audio"
            g.filename = replace_ext_fn(g.filename, ".flac")
        elif g.engine == "ytdlp":
            g.category = "video"
            if Path(g.filename).suffix.lower() in (".mp3", ".flac"):
                g.filename = replace_ext_fn(g.filename, ".mp4")

    def _grabbed_to_download_item(self: Any, g: GrabbedItem) -> DownloadItem:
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

    def _update_grabbed_item(self: Any, item_id: str, payload: dict[str, Any]) -> None:
        sanitize_fn = _br_attr("sanitize_filename", sanitize_filename, _ORIG_SANITIZE_FILENAME)
        resolve_media_fn = _br_attr(
            "resolve_grabbed_media_selection", resolve_grabbed_media_selection, _ORIG_RESOLVE_MEDIA_SEL
        )
        with self._grab_lock:
            for g in self._grabbed:
                if g.id == item_id:
                    if "selected" in payload:
                        g.selected = bool(payload["selected"])
                    if "filename" in payload and str(payload["filename"]).strip():
                        g.filename = sanitize_fn(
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
                        if g.media_streams or g.audio_streams:
                            resolve_media_fn(g, changed_field=changed_field)
                        elif "selected_format" in payload:
                            self._apply_grabbed_format(g, g.selected_format)
                    break
        self._emit_grabber()

    def start_grabbed_items(self: Any, ids: list[str] | None = None) -> int:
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
        if skipped_dups:
            dup_msg = (
                f"Skipped {skipped_dups} duplicate transfer{'s' if skipped_dups > 1 else ''} already active or queued in Downloads."
                if to_start
                else "Selected transfer is already active or queued in Downloads."
            )
            self.emit_event(
                "toast",
                {
                    "type": "info",
                    "title": "Already in Queue",
                    "message": dup_msg,
                },
            )
        self._emit_grabber()
        return len(to_start)

    def _emit_grabber_now(self: Any) -> None:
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

    def _emit_grabber(self: Any, *, immediate: bool = True) -> None:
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
