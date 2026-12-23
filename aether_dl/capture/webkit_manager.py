# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""GTK4 + WebKitGTK 6.0 floating Linux capture window and WebKit session storage helpers."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from ..host_resolvers import is_file_host
from ..link_analyzer import is_ad_shortener_host, is_media_host
from ..net_utils import USER_AGENT, is_direct_extension
from ..platform_utils import open_external_url
from .hooks import (
    _get_glib,
    _get_gtk,
    _get_webkit,
    data_home,
    is_preintercept_download_url,
)
from .js_loader import (
    ANTI_OVERLAY_POPUP_GUARD_JS,
    CMP_AUTO_REJECT_JS,
    CMP_CSS_INJECTOR_JS,
    FLOW_ASSISTANT_PROBE_JS,
    HIDDEN_PROBE_JS,
)
from .policy import (
    CONTENT_BLOCKER_RULES_JSON,
    is_allowed_capture_navigation,
    is_allowed_subframe_download,
    is_blocked_internal_capture_target,
    is_known_ad_url,
)


def _session_dirs() -> tuple[str, str]:
    data_dir = data_home() / "aether-dl" / "web-session"
    cache_base = Path((os.environ.get("XDG_CACHE_HOME") or "").strip() or (Path.home() / ".cache")) / "aether-dl" / "web-session"
    data_dir.mkdir(parents=True, exist_ok=True)
    cache_base.mkdir(parents=True, exist_ok=True)
    for d in (data_dir, cache_base):
        try:
            d.chmod(0o700)
        except OSError:
            pass
    return str(data_dir), str(cache_base)


class AetherCaptureWindow:
    """Floating GTK4 + WebKitGTK 6.0 window for interactive host verification & capture."""

    def __init__(
        self,
        parent: Any,
        session: Any,
        on_close: Any,
        on_load_finished: Any = None,
        on_unwrapped_url: Any = None,
        on_manual_navigate: Any = None,
        on_popup_blocked: Any = None,
    ) -> None:
        GLib = _get_glib()
        Gtk = _get_gtk()
        WebKit = _get_webkit()
        self._on_close = on_close
        self._on_load_finished = on_load_finished
        self._on_unwrapped_url = on_unwrapped_url
        self._on_manual_navigate = on_manual_navigate
        self._on_popup_blocked = on_popup_blocked
        self._unwrap_mode = False
        self.win = Gtk.Window(
            title="AetherDL — Verify & Capture Download",
            transient_for=parent,
            modal=False,
        )
        self.win.set_default_size(980, 700)
        self.win.connect("close-request", self._handle_close_request)

        header = Gtk.HeaderBar()
        self.win.set_titlebar(header)

        nav_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=4)
        self.btn_back = Gtk.Button.new_from_icon_name("go-previous-symbolic")
        self.btn_back.set_tooltip_text("Back")
        self.btn_fwd = Gtk.Button.new_from_icon_name("go-next-symbolic")
        self.btn_fwd.set_tooltip_text("Forward")
        self.btn_reload = Gtk.Button.new_from_icon_name("view-refresh-symbolic")
        self.btn_reload.set_tooltip_text("Reload page")
        nav_box.append(self.btn_back)
        nav_box.append(self.btn_fwd)
        nav_box.append(self.btn_reload)
        header.pack_start(nav_box)

        self.url_entry = Gtk.Entry()
        self.url_entry.set_hexpand(True)
        self.url_entry.set_placeholder_text("Enter URL to verify or capture downloads…")
        header.set_title_widget(self.url_entry)

        self.btn_open_ext = Gtk.Button.new_from_icon_name("web-browser-symbolic")
        self.btn_open_ext.set_tooltip_text("Open current page in your default desktop browser")
        header.pack_end(self.btn_open_ext)

        root_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)

        banner = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        banner.set_margin_start(12)
        banner.set_margin_end(12)
        banner.set_margin_top(8)
        banner.set_margin_bottom(8)
        self.banner_lbl = Gtk.Label(
            label="Ad & popup blocker active • Complete any human check and click Download — AetherDL captures the file and reuses your session automatically."
        )
        self.banner_lbl.set_wrap(True)
        self.banner_lbl.set_xalign(0.0)
        self.banner_lbl.set_hexpand(True)
        banner.append(self.banner_lbl)
        self.blocked_lbl = Gtk.Label(label="")
        self.blocked_lbl.set_visible(False)
        banner.append(self.blocked_lbl)
        root_box.append(banner)

        self.progress_bar = Gtk.ProgressBar()
        self.progress_bar.set_visible(False)
        root_box.append(self.progress_bar)

        self._origin_url = ""
        self._blocked_ads = 0

        settings = WebKit.Settings()
        # Keep WebKitGTK's authentic native UA so Cloudflare Turnstile does not detect a Chrome UA on WebKit
        self._effective_user_agent = str(settings.get_user_agent() or USER_AGENT)
        settings.set_javascript_can_open_windows_automatically(False)
        settings.set_enable_developer_extras(False)

        ucm = WebKit.UserContentManager()
        self._ucm = ucm
        self._unwrap_script: Any = None
        self._overlay_guard_script: Any = None
        try:
            # Use human-gate-aware CMP CSS injector so CAPTCHA / Turnstile pages are never altered
            ucm.add_script(
                WebKit.UserScript(
                    CMP_CSS_INJECTOR_JS,
                    WebKit.UserContentInjectedFrames.TOP_FRAME,
                    WebKit.UserScriptInjectionTime.START,
                    None,
                    None,
                )
            )
            ucm.add_script(
                WebKit.UserScript(
                    CMP_AUTO_REJECT_JS,
                    WebKit.UserContentInjectedFrames.TOP_FRAME,
                    WebKit.UserScriptInjectionTime.END,
                    None,
                    None,
                )
            )
            # Register __aetherUnwrapMode BEFORE ANTI_OVERLAY_POPUP_GUARD_JS so document-START
            # execution order always defines the unwrap flag ahead of the popup guard.
            init_unwrap = WebKit.UserScript(
                "window.__aetherUnwrapMode = false;",
                WebKit.UserContentInjectedFrames.TOP_FRAME,
                WebKit.UserScriptInjectionTime.START,
                None,
                None,
            )
            ucm.add_script(init_unwrap)
            self._unwrap_script = init_unwrap
            guard_script = WebKit.UserScript(
                ANTI_OVERLAY_POPUP_GUARD_JS,
                WebKit.UserContentInjectedFrames.TOP_FRAME,
                WebKit.UserScriptInjectionTime.START,
                None,
                None,
            )
            ucm.add_script(guard_script)
            self._overlay_guard_script = guard_script
            filter_dir = Path(_session_dirs()[1]) / "filters"
            filter_dir.mkdir(parents=True, exist_ok=True)
            store = WebKit.UserContentFilterStore.new(str(filter_dir))
            rules_bytes = GLib.Bytes.new(CONTENT_BLOCKER_RULES_JSON.encode("utf-8"))

            def _on_filter_saved(st: Any, res: Any) -> None:
                try:
                    flt = st.save_finish(res)
                    if flt is not None:
                        ucm.add_filter(flt)
                except Exception:
                    pass

            store.save("aether_adblock_v1", rules_bytes, None, _on_filter_saved)
        except Exception:
            pass

        self.webview = WebKit.WebView(
            network_session=session,
            settings=settings,
            user_content_manager=ucm,
        )
        self.webview.set_vexpand(True)
        self.webview.set_hexpand(True)
        root_box.append(self.webview)
        self.win.set_child(root_box)

        self.btn_back.connect("clicked", lambda *_: self.webview.go_back())
        self.btn_fwd.connect("clicked", lambda *_: self.webview.go_forward())
        self.btn_reload.connect("clicked", lambda *_: self.webview.reload())
        self.btn_open_ext.connect("clicked", lambda *_: self._open_in_external_browser())
        self.url_entry.connect("activate", self._on_manual_url_activate)
        self.webview.connect("notify::uri", self._on_uri_changed)
        self.webview.connect("notify::estimated-load-progress", self._on_progress_changed)
        self.webview.connect("create", self._on_create_popup)
        self.webview.connect("decide-policy", self._on_decide_policy)
        self.webview.connect("load-changed", self._on_load_changed)

    def _on_manual_url_activate(self, entry: Any) -> None:
        raw = str(entry.get_text() or "").strip()
        if not raw:
            return
        clean = raw if ("://" in raw or raw.startswith(("about:", "data:", "blob:"))) else f"https://{raw}"
        is_unwrap = is_ad_shortener_host(clean)
        if self._on_manual_navigate is not None:
            try:
                self._on_manual_navigate(clean)
            except Exception:
                pass
        self.load_url(clean, unwrap_mode=is_unwrap)

    def _on_uri_changed(self, wv: Any, _pspec: Any) -> None:
        uri = wv.get_uri() or ""
        if uri and uri != self.url_entry.get_text():
            self.url_entry.set_text(uri)
        self.btn_back.set_sensitive(bool(wv.can_go_back()))
        self.btn_fwd.set_sensitive(bool(wv.can_go_forward()))
        if (
            self._unwrap_mode
            and uri
            and not uri.startswith(("about:", "data:", "blob:"))
            and not is_known_ad_url(uri)
            and not is_blocked_internal_capture_target(uri, self._origin_url)
            and not is_ad_shortener_host(uri)
            and (is_file_host(uri) or is_media_host(uri) or is_direct_extension(uri) or uri.lower().startswith("magnet:"))
        ):
            self._unwrap_mode = False
            self._sync_unwrap_mode_js()
            if self._on_unwrapped_url is not None:
                try:
                    self._on_unwrapped_url(uri)
                except Exception:
                    pass

    def _on_progress_changed(self, wv: Any, _pspec: Any) -> None:
        prog = float(wv.get_estimated_load_progress() or 0.0)
        if 0.0 < prog < 1.0:
            self.progress_bar.set_fraction(prog)
            self.progress_bar.set_visible(True)
        else:
            self.progress_bar.set_visible(False)

    def _note_blocked_ad(self) -> None:
        self._blocked_ads += 1
        n = self._blocked_ads
        self.blocked_lbl.set_text(f"Blocked {n} ad popup" + ("" if n == 1 else "s"))
        self.blocked_lbl.set_visible(True)
        try:
            self.webview.evaluate_javascript(
                "try { window.__aetherPopupBlockedAt = Date.now(); } catch (_) {}",
                -1,
                "aether_capture_probe",
                None,
                None,
                None,
            )
        except Exception:
            pass
        cb = getattr(self, "_on_popup_blocked", None)
        if callable(cb):
            try:
                cb()
            except Exception:
                pass

    def _on_create_popup(self, _wv: Any, nav_action: Any) -> Any:
        try:
            req = nav_action.get_request()
            uri = req.get_uri() if req else ""
            if uri and is_blocked_internal_capture_target(uri, self._origin_url):
                self._note_blocked_ad()
                return None
            base = self._origin_url or self.current_uri()
            uri_low = uri.lower()
            allow_cdn = bool(
                uri
                and uri_low.startswith(("http://", "https://"))
                and not is_known_ad_url(uri)
                and (is_preintercept_download_url(uri, self._origin_url or base) or is_direct_extension(uri))
            )
            allow_unwrap_popup = bool(
                self._unwrap_mode
                and (
                    is_file_host(uri)
                    or is_media_host(uri)
                    or (uri_low.startswith(("http://", "https://")) and is_direct_extension(uri))
                    or uri_low.startswith("magnet:")
                )
            )
            if uri and uri_low.startswith("magnet:"):
                if self._unwrap_mode:
                    self._unwrap_mode = False
                    self._sync_unwrap_mode_js()
                    if self._on_unwrapped_url is not None:
                        try:
                            self._on_unwrapped_url(uri)
                        except Exception:
                            pass
                else:
                    self._note_blocked_ad()
                return None
            if uri and not is_known_ad_url(uri) and (
                allow_unwrap_popup or allow_cdn or is_allowed_capture_navigation(uri, base)
            ):
                self.webview.load_uri(uri)
            elif uri:
                self._note_blocked_ad()
        except Exception:
            pass
        return None

    def _on_decide_policy(self, _wv: Any, decision: Any, decision_type: Any) -> bool:
        WebKit = _get_webkit()
        try:
            if decision_type == WebKit.PolicyDecisionType.NAVIGATION_ACTION:
                nav_action = decision.get_navigation_action()
                nav_type = nav_action.get_navigation_type() if nav_action else None
                req = nav_action.get_request() if nav_action else None
                uri = req.get_uri() if req else ""
                if uri and is_blocked_internal_capture_target(uri, self._origin_url):
                    decision.ignore()
                    self._note_blocked_ad()
                    return True
                if uri and uri.lower().startswith("magnet:"):
                    decision.ignore()
                    if self._unwrap_mode:
                        self._unwrap_mode = False
                        self._sync_unwrap_mode_js()
                        if self._on_unwrapped_url is not None:
                            try:
                                self._on_unwrapped_url(uri)
                            except Exception:
                                pass
                    else:
                        self._note_blocked_ad()
                    return True
                if (
                    uri
                    and nav_type in (WebKit.NavigationType.OTHER, WebKit.NavigationType.LINK_CLICKED)
                    and is_known_ad_url(uri)
                ):
                    decision.ignore()
                    self._note_blocked_ad()
                    return True
            elif decision_type == WebKit.PolicyDecisionType.RESPONSE:
                resp = decision.get_response()
                uri = resp.get_uri() if resp else ""
                mime = str(resp.get_mime_type() or "").lower() if resp else ""
                status = int(resp.get_status_code() or 0) if resp and hasattr(resp, "get_status_code") else 0
                hdrs = resp.get_http_headers() if resp else None
                cdisp = ""
                if hdrs is not None and hasattr(hdrs, "get_one"):
                    cdisp = str(hdrs.get_one("Content-Disposition") or "").lower()
                ok_status = status == 0 or (200 <= status < 400)
                base = self._origin_url or self.current_uri()
                if ok_status and ("attachment" in cdisp or (not decision.is_mime_type_supported() and uri)):
                    if uri and (is_known_ad_url(uri) or is_blocked_internal_capture_target(uri, self._origin_url)):
                        decision.ignore()
                        self._note_blocked_ad()
                        return True
                    is_main_res = bool(
                        decision.is_main_frame_main_resource()
                        if hasattr(decision, "is_main_frame_main_resource")
                        else True
                    )
                    if not is_main_res and uri and not is_allowed_subframe_download(uri, base, self._origin_url):
                        decision.ignore()
                        self._note_blocked_ad()
                        return True
                    decision.download()
                    return True
                if (
                    decision.is_main_frame_main_resource()
                    and "html" in mime
                    and uri
                    and not self._unwrap_mode
                    and not is_allowed_capture_navigation(uri, base)
                ):
                    decision.ignore()
                    self._note_blocked_ad()
                    return True
        except Exception:
            pass
        return False

    def _handle_close_request(self, *_args: object) -> bool:
        self._on_close()
        return False

    def load_url(self, url: str, *, unwrap_mode: bool = False) -> None:
        clean = url.strip()
        if clean and "://" not in clean and not clean.startswith(("about:", "data:", "blob:")):
            clean = "https://" + clean
        if clean:
            self._origin_url = clean
            self._unwrap_mode = bool(unwrap_mode)
            self._blocked_ads = 0
            self.blocked_lbl.set_visible(False)
            if self._unwrap_mode:
                self.banner_lbl.set_text(
                    "Ad & popup blocker active • Click through the redirect page(s) — AetherDL will automatically capture the final download link."
                )
            else:
                self.banner_lbl.set_text(
                    "Ad & popup blocker active • Complete any human check and click Download — AetherDL captures the file and reuses your session automatically."
                )
            self.url_entry.set_text(clean)
            self._sync_unwrap_mode_js()
            self.webview.load_uri(clean)

    def _sync_unwrap_mode_js(self, *, force_script: bool = False) -> None:
        """Expose `window.__aetherUnwrapMode` at document START (before anti_overlay_guard) and on the live page."""
        WebKit = _get_webkit()
        flag = "true" if self._unwrap_mode else "false"
        src = f"window.__aetherUnwrapMode = {flag};"
        try:
            ucm = getattr(self, "_ucm", None)
            prev_flag = getattr(self, "_synced_unwrap_flag", None)
            if ucm is not None and WebKit is not None and (force_script or prev_flag is not bool(self._unwrap_mode)):
                prev_script = getattr(self, "_unwrap_script", None)
                guard_script = getattr(self, "_overlay_guard_script", None)
                can_remove = hasattr(ucm, "remove_script")
                if prev_script is not None and can_remove:
                    try:
                        ucm.remove_script(prev_script)
                    except Exception:
                        pass
                removed_guard = False
                if guard_script is not None and can_remove:
                    try:
                        ucm.remove_script(guard_script)
                        removed_guard = True
                    except Exception:
                        pass
                new_script = WebKit.UserScript(
                    src,
                    WebKit.UserContentInjectedFrames.TOP_FRAME,
                    WebKit.UserScriptInjectionTime.START,
                    None,
                    None,
                )
                ucm.add_script(new_script)
                self._unwrap_script = new_script
                self._synced_unwrap_flag = bool(self._unwrap_mode)
                if removed_guard and guard_script is not None:
                    ucm.add_script(guard_script)
        except Exception:
            pass
        try:
            self.webview.evaluate_javascript(src, -1, None, None, None, None)
        except Exception:
            pass

    def _on_load_changed(self, _wv: Any, load_event: Any) -> None:
        WebKit = _get_webkit()
        if load_event in (WebKit.LoadEvent.COMMITTED, WebKit.LoadEvent.FINISHED):
            self._sync_unwrap_mode_js()
        if load_event == WebKit.LoadEvent.FINISHED and self._on_load_finished is not None:
            try:
                self._on_load_finished()
            except Exception:
                pass

    def run_hidden_probe(self, on_result: Any) -> None:
        def _done(wv: Any, res: Any) -> None:
            raw = ""
            try:
                val = wv.evaluate_javascript_finish(res)
                if val is not None:
                    raw = str(val.to_string() or "")
            except Exception:
                raw = ""
            on_result(raw)

        try:
            self.webview.evaluate_javascript(HIDDEN_PROBE_JS, -1, "aether_capture_probe", None, None, _done)
        except Exception:
            on_result("")

    def run_flow_probe(self, on_result: Any) -> None:
        def _done(wv: Any, res: Any) -> None:
            raw = ""
            try:
                val = wv.evaluate_javascript_finish(res)
                if val is not None:
                    raw = str(val.to_string() or "")
            except Exception:
                raw = ""
            on_result(raw)

        try:
            self.webview.evaluate_javascript(FLOW_ASSISTANT_PROBE_JS, -1, "aether_capture_probe", None, None, _done)
        except Exception:
            on_result("")

    def set_banner_text(self, text: str) -> None:
        try:
            if hasattr(self, "banner_lbl") and self.banner_lbl is not None:
                self.banner_lbl.set_text(text)
        except Exception:
            pass

    def present(self) -> None:
        self.win.present()

    def is_visible(self) -> bool:
        return bool(self.win.get_visible())

    def current_uri(self) -> str:
        return str(self.webview.get_uri() or self.url_entry.get_text() or "")

    def effective_user_agent(self) -> str:
        return self._effective_user_agent or USER_AGENT

    def _open_in_external_browser(self) -> None:
        uri = self.current_uri()
        if not uri or not uri.lower().startswith(("http://", "https://")):
            return
        try:
            open_external_url(uri)
        except Exception:
            pass

    def close(self) -> None:
        try:
            self.win.close()
        except Exception:
            pass


def __getattr__(name: str) -> Any:
    if name == "CaptureSessionManager":
        from .session_manager import CaptureSessionManager

        return CaptureSessionManager
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
