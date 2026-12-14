# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Proxy pool discovery, route reconciliation, redaction, and proxy/Debrid RPC mixin for Bridge."""

from __future__ import annotations

import threading
import time
from typing import Any
from urllib.parse import urlparse

from ..database import Database
from ..debrid import (
    invalidate_domain_cache,
    is_debrid_cdn_url,
    test_account as test_debrid_account,
)
from ..models import AppSettings, _sanitize_route_label
from ..proxy_manager import (
    NoHealthyProxyError,
    ProxyManager,
    RouteSpec,
    _acquire_socks_http_relay,
    base_proxy_id,
    redact_proxy_secrets,
)
from ..quotas import host_key_from_url, is_ip_scoped_quota_host
from . import _br_attr, _rpc_action

_ORIG_INVALIDATE_DOMAIN_CACHE = invalidate_domain_cache
_ORIG_IS_DEBRID_CDN_URL = is_debrid_cdn_url
_ORIG_TEST_DEBRID_ACCOUNT = test_debrid_account
_ORIG_ACQUIRE_SOCKS_HTTP_RELAY = _acquire_socks_http_relay
_ORIG_REDACT_PROXY_SECRETS = redact_proxy_secrets
_ORIG_HOST_KEY_FROM_URL = host_key_from_url
_ORIG_IS_IP_SCOPED_QUOTA_HOST = is_ip_scoped_quota_host


class BridgeProxyMixin:
    """Proxy discovery, route selection/reconciliation, secret redaction, and proxy RPC actions."""

    def _startup_local_proxy_scan_safe(self: Any) -> None:
        try:
            if not getattr(self, "_shutting_down", False):
                self._run_local_proxy_discovery(notify_toast=False)
        except Exception:
            pass

    def _run_local_proxy_discovery(
        self: Any,
        *,
        notify_toast: bool = False,
        force_scan: bool = False,
    ) -> dict[str, Any]:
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

    @property
    def _proxy_mgr(self: Any) -> ProxyManager:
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

    def _schedule_proxies_updated(self: Any) -> None:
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
    def proxy_manager(self: Any) -> ProxyManager:
        return self._proxy_mgr

    def _redact_bridge_error(self: Any, text: str, *, extra_route: RouteSpec | None = None) -> str:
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
        redact_fn = _br_attr("redact_proxy_secrets", redact_proxy_secrets, _ORIG_REDACT_PROXY_SECRETS)
        return redact_fn(str(text), extra or None)

    def _emit_proxies_updated(self: Any) -> dict[str, Any]:
        pm = self._proxy_mgr
        payload = {
            "proxies": pm.list_proxies(for_ui=True),
            "summary": pm.get_summary(self.settings),
        }
        self.emit_event("proxies_updated", payload)
        return payload

    def _debrid_provider_configured(self: Any) -> bool:
        s = getattr(self, "settings", None)
        prov = str(getattr(s, "debrid_provider", "none") or "none").strip().lower()
        return prov != "none" and bool(str(getattr(s, "debrid_api_key", "") or "").strip())

    def _is_debrid_cdn_url(self: Any, url: str) -> bool:
        # URL-based Debrid proxy bypass only applies when a Debrid account is actually configured
        is_cdn_fn = _br_attr("is_debrid_cdn_url", is_debrid_cdn_url, _ORIG_IS_DEBRID_CDN_URL)
        return self._debrid_provider_configured() and is_cdn_fn(url)

    def _select_pypi_route_and_pip_proxy(self: Any, *, need_pip_proxy: bool = False) -> tuple[RouteSpec, str]:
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
            acquire_fn = _br_attr("_acquire_socks_http_relay", _acquire_socks_http_relay, _ORIG_ACQUIRE_SOCKS_HTTP_RELAY)
            relay = acquire_fn(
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

    def _reconcile_grabbed_routes(self: Any) -> int:
        """Reconcile proxy route pins on staged LinkGrabber items after proxy pool or settings changes."""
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

        hk_fn = _br_attr("host_key_from_url", host_key_from_url, _ORIG_HOST_KEY_FROM_URL)
        ip_scoped_fn = _br_attr("is_ip_scoped_quota_host", is_ip_scoped_quota_host, _ORIG_IS_IP_SCOPED_QUOTA_HOST)
        redact_fn = _br_attr("redact_proxy_secrets", redact_proxy_secrets, _ORIG_REDACT_PROXY_SECRETS)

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
            hk = (ghk or hk_fn(gurl) or "").strip().lower()
            if rid != "direct":
                pid = base_proxy_id(rid)
                keep = mode in ("auto_rotate", "always_proxy") and pid in live_labels
                if keep and not ProxyManager._matches_hosts_filter(hosts_filter, hk, gurl):
                    keep = False
                if keep and mode == "auto_rotate" and not ip_scoped_fn(hk, gurl):
                    keep = False
                if keep:
                    fresh = _sanitize_route_label(redact_fn(live_labels[pid]))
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
                    and ip_scoped_fn(hk, gurl)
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
                    and ip_scoped_fn(hk, gurl)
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

    def _reconcile_all_proxy_routes(self: Any) -> None:
        """Reconcile both LinkGrabber staged items and DownloadManager items/quotas on proxy changes."""
        inv_fn = _br_attr("invalidate_domain_cache", invalidate_domain_cache, _ORIG_INVALIDATE_DOMAIN_CACHE)
        inv_fn()
        self._reconcile_grabbed_routes()
        reconcile_dl = getattr(self.downloader, "reconcile_proxy_routes", None)
        if callable(reconcile_dl):
            try:
                reconcile_dl()
            except Exception:
                pass
        self._emit_downloads_update()

    @_rpc_action("proxy_list")
    def _rpc_proxy_list(self: Any, payload: dict[str, Any]) -> Any:
        pm = self._proxy_mgr
        return {
            "proxies": pm.list_proxies(for_ui=True),
            "summary": pm.get_summary(self.settings),
        }

    @_rpc_action("proxy_add")
    def _rpc_proxy_add(self: Any, payload: dict[str, Any]) -> Any:
        pm = self._proxy_mgr
        added = pm.add_proxies(str(payload.get("text") or ""))
        snap = self._emit_proxies_updated()
        self._reconcile_all_proxy_routes()
        return {
            "proxies": snap["proxies"],
            "added": added,
            "summary": snap["summary"],
        }

    @_rpc_action("proxy_add_preset")
    def _rpc_proxy_add_preset(self: Any, payload: dict[str, Any]) -> Any:
        pm = self._proxy_mgr
        preset_entry = pm.add_preset(str(payload.get("preset") or ""))
        snap = self._emit_proxies_updated()
        self._reconcile_all_proxy_routes()
        return {
            "proxies": snap["proxies"],
            "added": [preset_entry],
            "summary": snap["summary"],
        }

    @_rpc_action("proxy_update")
    def _rpc_proxy_update(self: Any, payload: dict[str, Any]) -> Any:
        pm = self._proxy_mgr
        pm.update_proxy(str(payload.get("id") or ""), dict(payload.get("patch") or {}))
        snap = self._emit_proxies_updated()
        self._reconcile_all_proxy_routes()
        return {
            "proxies": snap["proxies"],
            "summary": snap["summary"],
        }

    @_rpc_action("proxy_remove")
    def _rpc_proxy_remove(self: Any, payload: dict[str, Any]) -> Any:
        pm = self._proxy_mgr
        pm.remove_proxy(str(payload.get("id") or ""))
        snap = self._emit_proxies_updated()
        self._reconcile_all_proxy_routes()
        return {
            "proxies": snap["proxies"],
            "summary": snap["summary"],
        }

    @_rpc_action("proxy_clear")
    def _rpc_proxy_clear(self: Any, payload: dict[str, Any]) -> Any:
        pm = self._proxy_mgr
        pm.clear_proxies()
        snap = self._emit_proxies_updated()
        self._reconcile_all_proxy_routes()
        return {
            "proxies": [],
            "summary": snap["summary"],
        }

    @_rpc_action("proxies_discover_local", "proxy_discover_local")
    def _rpc_proxies_discover_local(self: Any, payload: dict[str, Any]) -> Any:
        return self._run_local_proxy_discovery(
            notify_toast=bool(payload.get("notify", True)),
            force_scan=True,
        )

    @_rpc_action("proxy_test")
    def _rpc_proxy_test(self: Any, payload: dict[str, Any]) -> Any:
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

    @_rpc_action("reconnect_test")
    def _rpc_reconnect_test(self: Any, payload: dict[str, Any]) -> Any:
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

    @_rpc_action("debrid_test")
    def _rpc_debrid_test(self: Any, payload: dict[str, Any]) -> Any:
        provider = str(payload.get("provider") or self.settings.debrid_provider)
        api_key = str(payload.get("api_key") if payload.get("api_key") is not None else self.settings.debrid_api_key)
        test_deb_fn = _br_attr("test_debrid_account", test_debrid_account, _ORIG_TEST_DEBRID_ACCOUNT)
        hk_fn = _br_attr("host_key_from_url", host_key_from_url, _ORIG_HOST_KEY_FROM_URL)
        if (
            not bool(getattr(self.settings, "proxy_bypass_debrid", True))
            and str(getattr(self.settings, "proxy_mode", "off") or "off") != "off"
        ):
            debrid_api_urls = {
                "realdebrid": "https://api.real-debrid.com/",
                "alldebrid": "https://api.alldebrid.com/",
                "torbox": "https://api.torbox.app/",
                "debridlink": "https://debrid-link.com/",
                "premiumize": "https://www.premiumize.me/",
            }
            prov_url = debrid_api_urls.get(provider.strip().lower(), "")
            prov_hk = hk_fn(prov_url) if prov_url else ""
            try:
                rt = self._proxy_mgr.select_route(self.settings, host_key=prov_hk, url=prov_url, is_debrid=True)
            except NoHealthyProxyError as exc:
                return {"ok": False, "message": self._redact_bridge_error(str(exc))}
            if rt.proxy_url:
                return test_deb_fn(provider, api_key, proxy_url=rt.proxy_url)
        return test_deb_fn(provider, api_key)
