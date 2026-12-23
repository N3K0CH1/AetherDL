# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Guided Capture session launch, route affinity, cooldown proxy rotation, and completion mixin for Bridge."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

from ..models import _sanitize_route_label
from ..net_utils import callable_accepts_kwarg, is_internal_url
from ..proxy_manager import DUAL_STACK_DIRECT_IDS, NoHealthyProxyError, RouteSpec
from ..quotas import host_key_from_url
from ..web_capture import mark_preintercept_bypass, should_use_hidden_first
from . import _br_attr

_ORIG_HOST_KEY_FROM_URL = host_key_from_url
_ORIG_MARK_PREINTERCEPT_BYPASS = mark_preintercept_bypass


class BridgeCaptureMixin:
    """Guided Capture routing, window launch, cooldown rotation, and completion callbacks."""

    def _select_capture_route(
        self: Any,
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
            hk_fn = _br_attr("host_key_from_url", host_key_from_url, _ORIG_HOST_KEY_FROM_URL)
            hk = hk_fn(url)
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

    def _handle_capture_open_url(self: Any, req_id: str | None, payload: dict[str, Any]) -> None:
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

        hidden_req = bool(payload.get("hidden_first", False))
        err_hint = str(payload.get("error") or "")
        grabbed_id = str(payload.get("grabbed_id") or "")
        replace_dl_id = str(payload.get("download_id") or "")
        explicit_skip_preintercept = payload.get("skip_preintercept") is True
        skip_preintercept = explicit_skip_preintercept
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
                    matched_resolved_url = str(match_d.get("resolved_url") or "")
                    # When we have the exact stale CDN URL, bypass only that URL via mark_preintercept_bypass
                    # rather than disabling Request & Response pre-intercept globally for newly minted URLs.
                    if not matched_resolved_url:
                        skip_preintercept = True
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
        mark_bypass_fn = _br_attr(
            "mark_preintercept_bypass", mark_preintercept_bypass, _ORIG_MARK_PREINTERCEPT_BYPASS
        )
        if matched_resolved_url:
            mark_bypass_fn(matched_resolved_url, exact=True)
        elif explicit_skip_preintercept:
            mark_bypass_fn(cap_url, exact=True)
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

    def _auto_open_capture_if_idle(
        self: Any,
        url: str,
        save_dir: str,
        grabbed_id: str,
        error_text: str = "",
    ) -> None:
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
        self: Any,
        session_snapshot: dict[str, Any],
        host_key: str,
        wait_seconds: int,
        message: str,
    ) -> None:
        """Record per-route host cooldown from capture browser and auto-rotate up to 3 proxy routes."""
        if getattr(self, "_shutting_down", False):
            return
        hk_fn = _br_attr("host_key_from_url", host_key_from_url, _ORIG_HOST_KEY_FROM_URL)
        snap = session_snapshot if isinstance(session_snapshot, dict) else {}
        orig_url = str(snap.get("orig_url") or snap.get("current_url") or "").strip()
        save_dir = str(snap.get("save_dir") or self.settings.download_dir)
        grabbed_id = str(snap.get("grabbed_id") or "")
        replace_dl_id = str(snap.get("replace_download_id") or "")
        route_id = str(snap.get("route_id") or "direct").strip() or "direct"
        skip_preintercept = bool(snap.get("skip_preintercept", False))
        unwrap_mode_snap = bool(snap.get("unwrap_mode", False))
        trusted_hk = (hk_fn(orig_url) or "").strip().lower()
        cand_hk = str(host_key or "").strip().lower()
        eff_hk = trusted_hk or cand_hk
        try:
            wait_s = max(1, min(30 * 86400, int(wait_seconds or 1800)))
        except (TypeError, ValueError):
            wait_s = 1800
        clean_msg = self._redact_bridge_error(str(message or "Host free download cooldown active"))[:220]

        rot_key = grabbed_id or replace_dl_id or orig_url or eff_hk
        with self._capture_rot_lock:
            cooled = self._capture_cooled_routes.get(rot_key)
            if cooled is not None and route_id in cooled:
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

    def on_capture_unwrapped(self: Any, grabbed_id: str, final_url: str) -> None:
        """Replace an interactive ad-shortener card with the newly unwrapped destination URL."""
        clean_final = str(final_url or "").strip()
        saved_dir = ""
        orig_url = ""
        if grabbed_id:
            with self._grab_lock:
                for g in self._grabbed:
                    if g.id == grabbed_id:
                        saved_dir = g.save_dir
                        orig_url = str(getattr(g, "url", "") or "").strip()
                        break
        try:
            parsed_final = urlparse(clean_final)
        except ValueError:
            parsed_final = None
        scheme = (parsed_final.scheme or "").lower() if parsed_final is not None else ""
        is_valid_scheme = (
            (scheme in ("http", "https") and bool(parsed_final and parsed_final.hostname))
            or (scheme == "magnet" and clean_final.lower().startswith("magnet:?"))
        )
        is_blocked_internal = (
            scheme in ("http", "https")
            and is_internal_url(clean_final)
            and (not orig_url or not is_internal_url(orig_url))
        )
        if not is_valid_scheme or is_blocked_internal:
            self.emit_event(
                "toast",
                {
                    "type": "warning",
                    "title": "Blocked Unsafe Redirect",
                    "message": (
                        "Blocked redirect from a remote link to a local or internal network address."
                        if is_blocked_internal
                        else "Blocked unsupported or invalid unwrapped redirect URL."
                    ),
                },
            )
            return
        if grabbed_id:
            with self._grab_lock:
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
            clean_final,
            source="capture_unwrap",
            default_save_dir=saved_dir,
        )

    def on_capture_completed(
        self: Any,
        grabbed_id: str = "",
        replace_download_id: str = "",
        orig_url: str = "",
    ) -> None:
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
