# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""GTK4 + WebKitGTK 6.0 native Linux window, clipboard monitor, and notifications."""

from __future__ import annotations

import base64
import hashlib
import os
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

try:
    import gi

    gi.require_version("Gtk", "4.0")
    gi.require_version("Gdk", "4.0")
    gi.require_version("WebKit", "6.0")

    from gi.repository import Gdk, Gio, GLib, GObject, Gtk, WebKit

    _HAS_GTK = True
except Exception:  # pragma: no cover - allow clean import when PyGObject/GTK4 is absent
    gi = None  # type: ignore[assignment]
    Gdk = Gio = GLib = GObject = Gtk = WebKit = None  # type: ignore[assignment]
    _HAS_GTK = False

Notify = None
if _HAS_GTK and gi is not None:
    try:  # libnotify is optional: fall back to GNotification when its typelib is missing
        gi.require_version("Notify", "0.7")
        from gi.repository import Notify  # type: ignore[no-redef]
    except (ValueError, ImportError):
        Notify = None  # type: ignore[assignment]

from . import APP_ID, APP_NAME
from .bridge import Bridge
from .database import Database
from .downloader import DownloadManager
from .link_analyzer import extract_urls
from .proxy_manager import NoHealthyProxyError, redact_proxy_secrets
from .web_capture import CaptureSessionManager

_GtkApplicationWindowBase: Any = Gtk.ApplicationWindow if _HAS_GTK else object
_GtkApplicationBase: Any = Gtk.Application if _HAS_GTK else object


class AetherWindow(_GtkApplicationWindowBase):
    """Frameless rounded desktop window embedding the WebKitGTK 6.0 UI."""

    RESIZE_MARGIN = 8

    def __init__(self, app: Gtk.Application) -> None:
        super().__init__(application=app, title=APP_NAME)
        self.set_default_size(1340, 860)
        self.set_size_request(960, 640)
        self.set_decorated(False)
        self.add_css_class("aether-frameless")
        self.set_icon_name(APP_ID)

        self._drag_rect: tuple[float, float, float, float] = (0.0, 0.0, 0.0, 0.0)
        self._last_press: tuple[Gdk.Device | None, float, float, int] = (None, 0.0, 0.0, 0)
        self._last_press_mono: float = 0.0
        self._last_n_press: int = 1
        self._resources_shut_down: bool = False
        self._init_icon_theme_and_css()

        self.db = Database()
        self.settings = self.db.load_settings()
        self.downloader = DownloadManager(self.db, self.settings)
        self.bridge = Bridge(self, self.db, self.downloader, self.settings)
        self.capture_manager = CaptureSessionManager(self, self.bridge)

        self._native_dialog = None
        self._is_maximized = False
        self._is_fullscreen = False
        self._is_tiled = False
        self._view_lock = threading.Lock()
        self._pending_view: str = ""
        self._pending_toasts: list[dict[str, Any]] = []
        self._ui_initialized: bool = False
        self._last_clip_hash = ""
        self._clip_seeded = False
        self._clip_cancellable: Gio.Cancellable | None = None
        self._last_cursor_name = ""
        self._cursor_cache: dict[str, Gdk.Cursor | None] = {}
        self._notif_ready = bool(Notify and Notify.init(APP_NAME))

        # Configure WebKitGTK 6.0 UserContentManager & WebView
        ucm = WebKit.UserContentManager()
        ucm.register_script_message_handler("aether", None)
        ucm.connect("script-message-received::aether", self._on_script_message)

        self.webview = WebKit.WebView(user_content_manager=ucm)
        ws = self.webview.get_settings()
        ws.set_enable_developer_extras(True)
        ws.set_allow_file_access_from_file_urls(True)
        ws.set_allow_universal_access_from_file_urls(True)
        ws.set_enable_smooth_scrolling(True)

        self.set_theme_bg(self.settings.theme)

        self.webview.connect("context-menu", self._on_context_menu)
        self.set_child(self.webview)

        # Native Wayland edge resizing & titlebar drag spacer
        motion_ctrl = Gtk.EventControllerMotion.new()
        motion_ctrl.set_propagation_phase(Gtk.PropagationPhase.CAPTURE)
        motion_ctrl.connect("motion", self._on_pointer_motion)
        self.add_controller(motion_ctrl)

        click_ctrl = Gtk.GestureClick.new()
        click_ctrl.set_button(1)
        click_ctrl.set_propagation_phase(Gtk.PropagationPhase.CAPTURE)
        click_ctrl.connect("pressed", self._on_pointer_pressed)
        self.add_controller(click_ctrl)

        release_ctrl = Gtk.EventControllerLegacy.new()
        release_ctrl.set_propagation_phase(Gtk.PropagationPhase.CAPTURE)
        release_ctrl.connect("event", self._on_legacy_event)
        self.add_controller(release_ctrl)

        self.connect("notify::maximized", self._on_window_state_changed)
        self.connect("notify::fullscreened", self._on_window_state_changed)
        self.connect("realize", self._on_realize_bind_toplevel)

        ui_index = Path(__file__).resolve().parent / "ui" / "index.html"
        self.webview.load_uri(ui_index.as_uri())

        # Wayland-compatible Clipboard Monitoring
        display = Gdk.Display.get_default()
        self._clipboard = display.get_clipboard() if display else None
        self._clip_handler_id: int | None = None
        if self._clipboard is not None:
            self._clip_handler_id = self._clipboard.connect("changed", self._on_clipboard_changed)
        self.connect("notify::is-active", self._on_active_changed)
        self.connect("close-request", self._on_close_request)

    def _init_icon_theme_and_css(self) -> None:
        display = Gdk.Display.get_default()
        if display is None:
            return
        assets_dir = Path(__file__).resolve().parent.parent / "assets"
        if assets_dir.exists():
            icon_theme = Gtk.IconTheme.get_for_display(display)
            icon_theme.add_search_path(str(assets_dir))
            icons_sub = assets_dir / "icons"
            if icons_sub.exists():
                icon_theme.add_search_path(str(icons_sub))
        Gtk.Window.set_default_icon_name(APP_ID)

        css = Gtk.CssProvider()
        css_text = (
            """
            window.aether-frameless,
            window.aether-frameless.background,
            window.aether-frameless.csd,
            window.aether-frameless.solid-csd,
            window.aether-frameless > contents {
                background-color: transparent;
                background-image: none;
                border: none;
                border-radius: 20px;
                box-shadow: none;
                outline: none;
                margin: 0;
            }
            window.aether-frameless.maximized,
            window.aether-frameless.fullscreen,
            window.aether-frameless.tiled,
            window.aether-frameless.maximized > contents,
            window.aether-frameless.fullscreen > contents,
            window.aether-frameless.tiled > contents {
                border-radius: 0px;
            }
            """
        )
        if hasattr(css, "load_from_string"):  # GTK 4.12+
            css.load_from_string(css_text)
        else:
            css.load_from_data(css_text.encode("utf-8"))
        Gtk.StyleContext.add_provider_for_display(
            display, css, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
        )

    def _edge_at(self, x: float, y: float) -> tuple[Gdk.SurfaceEdge | None, str]:
        if self.is_maximized() or self.is_fullscreen():
            return None, "default"
        w = self.get_width()
        h = self.get_height()
        m = self.RESIZE_MARGIN
        left = x <= m
        right = x >= (w - m)
        top = y <= m
        bottom = y >= (h - m)

        if top and left:
            return Gdk.SurfaceEdge.NORTH_WEST, "nw-resize"
        if top and right:
            return Gdk.SurfaceEdge.NORTH_EAST, "ne-resize"
        if bottom and left:
            return Gdk.SurfaceEdge.SOUTH_WEST, "sw-resize"
        if bottom and right:
            return Gdk.SurfaceEdge.SOUTH_EAST, "se-resize"
        if top:
            return Gdk.SurfaceEdge.NORTH, "n-resize"
        if bottom:
            return Gdk.SurfaceEdge.SOUTH, "s-resize"
        if left:
            return Gdk.SurfaceEdge.WEST, "w-resize"
        if right:
            return Gdk.SurfaceEdge.EAST, "e-resize"
        return None, "default"

    def _on_pointer_motion(self, _ctrl: Gtk.EventControllerMotion, x: float, y: float) -> None:
        _edge, cursor_name = self._edge_at(x, y)
        if cursor_name != self._last_cursor_name:
            self._last_cursor_name = cursor_name
            if cursor_name == "default":
                self.set_cursor(None)
                return
            cur = self._cursor_cache.get(cursor_name)
            if cur is None and cursor_name not in self._cursor_cache:
                cur = Gdk.Cursor.new_from_name(cursor_name, None)
                self._cursor_cache[cursor_name] = cur
            self.set_cursor(cur)

    def _on_pointer_pressed(
        self, gesture: Gtk.GestureClick, n_press: int, x: float, y: float
    ) -> None:
        surface = self.get_surface()
        if not isinstance(surface, Gdk.Toplevel):
            return
        device = gesture.get_current_event_device()
        timestamp = gesture.get_current_event_time()
        self._last_press = (device, x, y, timestamp)
        self._last_press_mono = time.monotonic()
        self._last_n_press = int(n_press or 1)

        edge, _ = self._edge_at(x, y)
        if edge is not None:
            gesture.set_state(Gtk.EventSequenceState.CLAIMED)
            surface.begin_resize(edge, device, 1, x, y, timestamp)

    def _on_legacy_event(self, _ctrl: Gtk.EventControllerLegacy, event: Gdk.Event) -> bool:
        try:
            if event.get_event_type() == Gdk.EventType.BUTTON_RELEASE and event.get_button() == 1:
                self._last_press_mono = 0.0
                self._last_press = (None, 0.0, 0.0, 0)
        except Exception:
            pass
        return False

    def window_begin_drag(self) -> bool:
        """Initiate native Wayland/X11 window move using the latest active pointer press serial."""
        if self._last_n_press >= 2 or self.is_fullscreen():
            return False
        if self._last_press_mono <= 0.0 or (time.monotonic() - self._last_press_mono) > 0.45:
            return False
        surface = self.get_surface()
        device, x, y, timestamp = self._last_press
        self._last_press_mono = 0.0
        self._last_press = (None, 0.0, 0.0, 0)
        if isinstance(surface, Gdk.Toplevel) and device is not None:
            surface.begin_move(device, 1, x, y, timestamp)
        return False

    def window_begin_resize(self, edge: str) -> bool:
        """Initiate native Wayland/X11 window edge resize using the latest active pointer press serial."""
        if self.is_maximized() or self.is_fullscreen() or Gdk is None:
            return False
        if self._last_press_mono <= 0.0 or (time.monotonic() - self._last_press_mono) > 0.45:
            return False
        edge_map = {
            "n": Gdk.SurfaceEdge.NORTH,
            "top": Gdk.SurfaceEdge.NORTH,
            "s": Gdk.SurfaceEdge.SOUTH,
            "bottom": Gdk.SurfaceEdge.SOUTH,
            "w": Gdk.SurfaceEdge.WEST,
            "left": Gdk.SurfaceEdge.WEST,
            "e": Gdk.SurfaceEdge.EAST,
            "right": Gdk.SurfaceEdge.EAST,
            "nw": Gdk.SurfaceEdge.NORTH_WEST,
            "top-left": Gdk.SurfaceEdge.NORTH_WEST,
            "ne": Gdk.SurfaceEdge.NORTH_EAST,
            "top-right": Gdk.SurfaceEdge.NORTH_EAST,
            "sw": Gdk.SurfaceEdge.SOUTH_WEST,
            "bottom-left": Gdk.SurfaceEdge.SOUTH_WEST,
            "se": Gdk.SurfaceEdge.SOUTH_EAST,
            "bottom-right": Gdk.SurfaceEdge.SOUTH_EAST,
        }
        gdk_edge = edge_map.get((edge or "").strip().lower())
        if gdk_edge is None:
            return False
        surface = self.get_surface()
        device, x, y, timestamp = self._last_press
        self._last_press_mono = 0.0
        self._last_press = (None, 0.0, 0.0, 0)
        if isinstance(surface, Gdk.Toplevel) and device is not None:
            surface.begin_resize(gdk_edge, device, 1, x, y, timestamp)
        return False

    def _on_realize_bind_toplevel(self, *_args: object) -> None:
        surface = self.get_surface()
        if isinstance(surface, Gdk.Toplevel):
            surface.connect("notify::state", self._on_window_state_changed)
            self._on_window_state_changed()

    def _on_window_state_changed(self, *_args: object) -> None:
        is_max = bool(self.is_maximized())
        is_fs = bool(self.is_fullscreen())
        is_tiled = False
        surface = self.get_surface()
        if isinstance(surface, Gdk.Toplevel):
            st = surface.get_state()
            tiled_mask = (
                Gdk.ToplevelState.TILED
                | Gdk.ToplevelState.TOP_TILED
                | Gdk.ToplevelState.RIGHT_TILED
                | Gdk.ToplevelState.BOTTOM_TILED
                | Gdk.ToplevelState.LEFT_TILED
            )
            is_tiled = bool(st & tiled_mask)
        changed = (
            is_max != self._is_maximized
            or is_fs != self._is_fullscreen
            or is_tiled != self._is_tiled
        )
        self._is_maximized = is_max
        self._is_fullscreen = is_fs
        self._is_tiled = is_tiled
        for cls_name, active in (("maximized", is_max), ("fullscreen", is_fs), ("tiled", is_tiled)):
            if active:
                self.add_css_class(cls_name)
            else:
                self.remove_css_class(cls_name)
        if changed:
            self.bridge.emit_event(
                "window_state_changed",
                {"maximized": is_max, "fullscreen": is_fs, "tiled": is_tiled},
            )

    def set_drag_region(self, x1: float, x2: float, y1: float, y2: float) -> bool:
        self._drag_rect = (float(x1), float(x2), float(y1), float(y2))
        return False

    def window_minimize(self) -> bool:
        self.minimize()
        return False

    def window_toggle_maximize(self) -> bool:
        if self.is_maximized():
            self.unmaximize()
        else:
            self.maximize()
        return False

    def window_close(self) -> bool:
        self.close()
        return False

    def _on_context_menu(self, _webview: object = None, _menu: object = None, hit_test: object = None, *_args: object) -> bool:
        # Allow native Cut/Copy/Paste/Select All inside editable fields & text selections; suppress elsewhere
        try:
            if hit_test is not None and (
                (hasattr(hit_test, "context_is_editable") and hit_test.context_is_editable())
                or (hasattr(hit_test, "context_is_selection") and hit_test.context_is_selection())
            ):
                return False
        except Exception:
            pass
        return True

    def _on_script_message(self, _ucm: WebKit.UserContentManager, js_value: object) -> None:
        try:
            raw = js_value.to_string()  # type: ignore[attr-defined]
        except Exception:
            return
        self.bridge.handle_message(raw)

    def set_theme_bg(self, theme: str) -> bool:
        """Use transparent WebView backdrop so frameless rounded window corners clip cleanly."""
        bg = Gdk.RGBA()
        bg.red = 0.0
        bg.green = 0.0
        bg.blue = 0.0
        bg.alpha = 0.0
        self.webview.set_background_color(bg)
        return False

    def run_on_main_thread(self, callback: Callable[[], Any]) -> None:
        """Schedule `callback` on the GTK main loop thread (unified Linux/Windows Bridge contract)."""
        if GLib is not None:
            GLib.idle_add(lambda: (callback(), False)[1])
        else:
            callback()

    def eval_js(self, script: str) -> bool:
        """Evaluate JavaScript on the WebView (must run on GTK main thread)."""
        try:
            self.webview.evaluate_javascript(script, -1, None, None, None, None, None)
        except Exception:
            pass
        return False

    def _on_clipboard_changed(self, clipboard: Gdk.Clipboard) -> None:
        if not self.bridge.settings.clipboard_monitor:
            return
        try:
            if clipboard.is_local():
                return
        except Exception:
            pass
        self._check_clipboard(clipboard)

    def _on_active_changed(self, *_args: object) -> None:
        if self.is_active() and self.bridge.settings.clipboard_monitor and self._clipboard:
            try:
                if hasattr(self._clipboard, "is_local") and self._clipboard.is_local():
                    return
            except Exception:
                pass
            self._check_clipboard(self._clipboard)

    def _clipboard_has_text(self, clipboard: Gdk.Clipboard) -> bool:
        try:
            formats = clipboard.get_formats()
            if formats is None:
                return True
            if formats.contain_gtype(GObject.TYPE_STRING):
                return True
            for mime in formats.get_mime_types() or []:
                mlow = str(mime or "").lower()
                if mlow.startswith("text/") or mlow in ("utf8_string", "string", "text"):
                    return True
            return False
        except Exception:
            return True

    def _check_clipboard(self, clipboard: Gdk.Clipboard) -> None:
        if not self._clipboard_has_text(clipboard):
            self._clip_seeded = True
            self._last_clip_hash = ""
            return
        if self._clip_cancellable is not None:
            try:
                self._clip_cancellable.cancel()
            except Exception:
                pass
        cancellable = Gio.Cancellable()
        self._clip_cancellable = cancellable
        clipboard.read_text_async(cancellable, self._on_clipboard_text_ready)

    def _on_clipboard_text_ready(self, clipboard: Gdk.Clipboard, res: Gio.AsyncResult) -> None:
        try:
            text = clipboard.read_text_finish(res)
        except GLib.Error as err:
            if err.matches(Gio.io_error_quark(), Gio.IOErrorEnum.CANCELLED):
                return
            # On Wayland, unfocused clipboard reads fail by design — wait until focused before seeding
            if self.is_active():
                self._clip_seeded = True
            return
        except Exception:
            if self.is_active():
                self._clip_seeded = True
            return
        if not text or len(text) > 512_000:
            self._clip_seeded = True
            if not text:
                self._last_clip_hash = ""
            return
        digest = hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()
        if not self._clip_seeded:
            self._clip_seeded = True
            self._last_clip_hash = digest
            return
        if digest == self._last_clip_hash:
            return
        self._last_clip_hash = digest

        def _scan_and_grab(raw_text: str) -> None:
            urls = extract_urls(raw_text)
            if urls:
                self.bridge.grab_links_from_text("\n".join(urls), source="clipboard")

        threading.Thread(target=_scan_and_grab, args=(text,), name="aether-clip-scan", daemon=True).start()

    def read_clipboard_text(self, callback: Callable[[str | None], None]) -> None:
        if not self._clipboard:
            callback(None)
            return

        def on_done(cb: Gdk.Clipboard, res: Gio.AsyncResult) -> None:
            try:
                callback(cb.read_text_finish(res))
            except Exception:
                callback(None)

        self._clipboard.read_text_async(None, on_done)

    def seed_clipboard_monitor(self) -> bool:
        """Seed the current clipboard hash whenever monitoring is enabled mid-session."""
        if self._clipboard:
            self._clip_seeded = False
            self._check_clipboard(self._clipboard)
        return False

    def set_clipboard_monitor(self, enabled: bool) -> bool:
        """Enable or disable clipboard monitoring (unified Linux/Windows Window contract)."""
        if hasattr(self, "settings") and self.settings is not None:
            self.settings.clipboard_monitor = bool(enabled)
        if enabled:
            self.seed_clipboard_monitor()
        return False

    def copy_to_clipboard(self, text: str) -> None:
        if not self._clipboard:
            return
        self._last_clip_hash = hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()
        self._clip_seeded = True
        val = GObject.Value(str, text)
        self._clipboard.set_content(Gdk.ContentProvider.new_for_value(val))

    def _file_dialog(
        self,
        title: str,
        mode: str,
        callback: Callable[[str | None], None],
        patterns: list[tuple[str, list[str]]] | None = None,
        initial_dir: str = "",
    ) -> None:
        """Open a file/folder chooser (GTK 4.10+ FileDialog, FileChooserNative on older GTK)."""
        if hasattr(Gtk, "FileDialog"):
            dialog = Gtk.FileDialog(title=title)
            if initial_dir and Path(initial_dir).exists():
                dialog.set_initial_folder(Gio.File.new_for_path(initial_dir))
            if patterns:
                filters = Gio.ListStore.new(Gtk.FileFilter)
                for name, pats in patterns:
                    flt = Gtk.FileFilter()
                    flt.set_name(name)
                    for pat in pats:
                        flt.add_pattern(pat)
                    filters.append(flt)
                dialog.set_filters(filters)

            def on_done(dlg: Gtk.FileDialog, res: Gio.AsyncResult) -> None:
                try:
                    gfile = dlg.select_folder_finish(res) if mode == "folder" else dlg.open_finish(res)
                    callback(gfile.get_path() if gfile else None)
                except Exception:
                    callback(None)

            if mode == "folder":
                dialog.select_folder(self, None, on_done)
            else:
                dialog.open(self, None, on_done)
            return

        action = Gtk.FileChooserAction.SELECT_FOLDER if mode == "folder" else Gtk.FileChooserAction.OPEN
        native = Gtk.FileChooserNative.new(title, self, action, "_Select", "_Cancel")
        if initial_dir and Path(initial_dir).exists():
            native.set_current_folder(Gio.File.new_for_path(initial_dir))
        for name, pats in patterns or []:
            flt = Gtk.FileFilter()
            flt.set_name(name)
            for pat in pats:
                flt.add_pattern(pat)
            native.add_filter(flt)

        def on_response(dlg: Gtk.FileChooserNative, response: int) -> None:
            path = None
            if response == Gtk.ResponseType.ACCEPT:
                gfile = dlg.get_file()
                path = gfile.get_path() if gfile else None
            self._native_dialog = None
            callback(path)

        self._native_dialog = native  # keep a reference alive
        native.connect("response", on_response)
        native.show()

    def pick_folder(self, initial_dir: str, callback: Callable[[str | None], None]) -> None:
        self._file_dialog("Select Download Folder", "folder", callback, initial_dir=initial_dir)

    def pick_text_file(self, callback: Callable[[str | None, str | None], None]) -> None:
        def on_path(path: str | None) -> None:
            if not path:
                callback(None, None)
                return
            callback(f"__FILE_PATH__:{path}", Path(path).name)

        self._file_dialog(
            "Import Link List or Torrent (.txt / .torrent)",
            "open",
            on_path,
            [("Link & Torrent Files", ["*.txt", "*.urls", "*.list", "*.torrent"]), ("All files", ["*"])],
        )

    def pick_cookies_file(self, callback: Callable[[str | None], None]) -> None:
        self._file_dialog(
            "Select cookies.txt",
            "open",
            callback,
            [("Cookies (cookies.txt)", ["*.txt", "*.cookies"]), ("All files", ["*"])],
        )

    def send_notification(self, title: str, body: str) -> None:
        def _show() -> bool:
            try:
                if self._notif_ready and Notify is not None:
                    n = Notify.Notification.new(title, body, APP_ID)
                    n.set_hint("desktop-entry", GLib.Variant.new_string(APP_ID))
                    n.show()
                else:
                    app = self.get_application()
                    if app is not None:
                        note = Gio.Notification.new(title)
                        note.set_body(body)
                        app.send_notification(None, note)
            except Exception:
                pass
            return False

        GLib.idle_add(_show)

    def open_capture_window(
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
        chromium_proxy_endpoint: tuple[str, str, str] | None = None,
    ) -> None:
        eff_route = route_spec
        eff_ep = chromium_proxy_endpoint
        pm = getattr(self.bridge, "_proxy_mgr", None)
        try:
            if eff_route is None and hasattr(self.bridge, "_select_capture_route"):
                eff_route, eff_ep = self.bridge._select_capture_route(
                    url,
                    grabbed_id=grabbed_id,
                    replace_dl_id=replace_download_id,
                )
            elif eff_route is not None and eff_ep is None and pm is not None:
                if not getattr(eff_route, "is_direct", True) and getattr(eff_route, "proxy_url", None):
                    eff_ep = pm.ensure_chromium_proxy_endpoint(eff_route)
        except NoHealthyProxyError as exc:
            msg = (
                self.bridge._redact_bridge_error(str(exc))
                if hasattr(self.bridge, "_redact_bridge_error")
                else redact_proxy_secrets(str(exc))
            )
            if hasattr(self.bridge, "emit_event"):
                self.bridge.emit_event(
                    "toast",
                    {
                        "type": "warning",
                        "title": "Capture Proxy Unavailable",
                        "message": msg,
                    },
                )
            return
        self.capture_manager.open_url(
            url,
            save_dir=save_dir or self.settings.download_dir,
            grabbed_id=grabbed_id,
            replace_download_id=replace_download_id,
            hidden_first=hidden_first,
            unwrap_mode=unwrap_mode,
            skip_preintercept=skip_preintercept,
            route_spec=eff_route,
            proxy_manager=pm,
            chromium_proxy_endpoint=eff_ep,
        )

    def clear_capture_session(self, callback: Callable[[], None] | None = None) -> None:
        self.capture_manager.clear_session_data(on_done=callback)

    def _shutdown_resources(self) -> None:
        """Release every child process, socket and DB handle (close + in-app restart before os.execv).

        Each step is isolated so one failing subsystem can never skip the remaining teardown (which
        would orphan aria2c / qbittorrent-nox / transmission-daemon / rtorrent / Chromium across restart).
        """
        if self._resources_shut_down:
            return
        self._resources_shut_down = True
        if self._clip_cancellable is not None:
            try:
                self._clip_cancellable.cancel()
            except Exception:
                pass
        if self._clipboard is not None and self._clip_handler_id is not None:
            try:
                self._clipboard.disconnect(self._clip_handler_id)
            except Exception:
                pass
            self._clip_handler_id = None

        def _capture_teardown() -> None:
            cm = self.capture_manager
            fn = getattr(cm, "shutdown", None)
            if callable(fn):
                fn()
            else:
                cm.close_window(force=True)

        for step in (
            self.bridge.shutdown,
            _capture_teardown,
            self.downloader.shutdown,
            self.db.close,
        ):
            try:
                step()
            except Exception as exc:  # noqa: BLE001 - keep tearing down the rest
                try:
                    print(f"AetherDL shutdown step failed: {redact_proxy_secrets(str(exc))}", file=sys.stderr)
                except Exception:
                    pass
        if self._notif_ready and Notify is not None:
            try:
                Notify.uninit()
            except Exception:
                pass
            self._notif_ready = False

    def restart_app(self) -> bool:
        """Request a clean GTK/D-Bus exit followed by re-exec in main.py."""
        app = self.get_application()
        if app is not None:
            app._restart_requested = True  # type: ignore[attr-defined]
        self._shutdown_resources()
        self.close()
        if app is not None:
            app.quit()
        return False

    def _on_close_request(self, *_args: object) -> bool:
        self._shutdown_resources()
        return False


class AetherApplication(_GtkApplicationBase):
    """GTK4 Application wrapper for AetherDL."""

    def __init__(self) -> None:
        super().__init__(
            application_id=APP_ID,
            flags=Gio.ApplicationFlags.HANDLES_COMMAND_LINE,
        )
        self._window: AetherWindow | None = None
        self._restart_requested: bool = False
        # Strong refs to every window ever created so main() can guarantee teardown before exit/os.execv
        # even if the window was destroyed without a close-request (app.quit(), session logout, ...).
        self._cleanup_windows: list[AetherWindow] = []

    def shutdown_all_resources(self) -> None:
        """Idempotently release child processes/sockets/DB of every window (safe to call repeatedly)."""
        windows = list(self._cleanup_windows)
        self._cleanup_windows.clear()
        for win in windows:
            try:
                win._shutdown_resources()
            except Exception:
                pass

    def _on_window_destroy(self, *_args: object) -> None:
        self._window = None

    def do_activate(self) -> None:
        if self._window is None:
            self._window = AetherWindow(self)
            self._window.connect("destroy", self._on_window_destroy)
            self._cleanup_windows.append(self._window)
        self._window.present()

    def do_command_line(self, command_line: Gio.ApplicationCommandLine) -> int:
        self.activate()
        args = command_line.get_arguments()[1:]
        if args and self._window is not None:
            window = self._window
            resolved_items: list[tuple[str, str, str]] = []
            _URL_PREFIXES = (
                "http://",
                "https://",
                "hxxp://",
                "hxxps://",
                "ftp://",
                "ftps://",
                "magnet:",
                "mega:",
                "ed2k://",
                "data:",
            )
            for arg in args:
                raw_arg = str(arg or "")
                low = raw_arg.strip().lower()
                if low.startswith(_URL_PREFIXES):
                    resolved_items.append(("text", raw_arg, raw_arg))
                    continue
                local_path: str | None = None
                try:
                    gfile = command_line.create_file_for_arg(arg)
                    if gfile is not None and gfile.is_native():
                        local_path = gfile.get_path()
                except Exception:
                    local_path = None
                if local_path:
                    resolved_items.append(("path", local_path, raw_arg))
                elif low.startswith("file://"):
                    continue
                else:
                    resolved_items.append(("text", raw_arg, raw_arg))

            def _process_cli_args() -> None:
                _non_link_exts = {
                    ".iso", ".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz", ".zst",
                    ".mp4", ".mkv", ".avi", ".mov", ".webm", ".mp3", ".flac", ".wav", ".ogg",
                    ".exe", ".msi", ".dll", ".pyd", ".sys", ".bin", ".img", ".cab",
                    ".deb", ".rpm", ".appimage",
                    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".pdf",
                }
                collected: list[str] = []
                got_torrent = False
                for kind, val, raw_arg in resolved_items:
                    if kind == "path":
                        p = Path(val)
                        is_existing_file = False
                        is_existing_entry = False
                        try:
                            is_existing_file = p.is_file()
                            is_existing_entry = is_existing_file or p.exists()
                        except OSError:
                            is_existing_file = False
                            is_existing_entry = False

                        if is_existing_file:
                            try:
                                size = p.stat().st_size
                                ext_low = p.suffix.lower()
                                if ext_low == ".torrent":
                                    if size <= 32 * 1024 * 1024:
                                        if window.bridge.grab_torrent_bytes(p.read_bytes(), str(p)) > 0:
                                            got_torrent = True
                                    continue
                                if ext_low not in _non_link_exts and size <= 16 * 1024 * 1024:
                                    raw_b = p.read_bytes()
                                    if raw_b.startswith((b"\xff\xfe", b"\xfe\xff")):
                                        collected.append(raw_b.decode("utf-16", errors="replace"))
                                    elif b"\x00" not in raw_b[:4096]:
                                        enc = "utf-8-sig" if raw_b.startswith(b"\xef\xbb\xbf") else "utf-8"
                                        collected.append(raw_b.decode(enc, errors="replace"))
                            except OSError:
                                pass
                            # Never leak a rejected local file path into grab_links_from_text
                            continue

                        if is_existing_entry or raw_arg.strip().lower().startswith("file://"):
                            continue
                    collected.append(raw_arg)
                joined = "\n".join(collected)
                if got_torrent:
                    toast_payload = {
                        "type": "info",
                        "title": "Torrent Opened",
                        "message": "Staged .torrent file in LinkGrabber.",
                    }
                    emit_nav = False
                    emit_toast = False
                    vlock = getattr(window, "_view_lock", None)
                    if vlock is not None:
                        with vlock:
                            if not getattr(window, "_ui_initialized", False):
                                if not getattr(window, "_pending_view", ""):
                                    window._pending_view = "grabber"
                                if hasattr(window, "_pending_toasts"):
                                    window._pending_toasts.append(toast_payload)
                            else:
                                emit_nav = True
                                emit_toast = True
                    else:
                        if not getattr(window, "_ui_initialized", False):
                            if not getattr(window, "_pending_view", ""):
                                window._pending_view = "grabber"
                            if hasattr(window, "_pending_toasts"):
                                window._pending_toasts.append(toast_payload)
                        else:
                            emit_nav = True
                            emit_toast = True
                    if emit_nav:
                        window.bridge.emit_event("navigate_view", {"view": "grabber"})
                    if emit_toast:
                        window.bridge.emit_event("toast", toast_payload)
                if joined.strip():
                    window.bridge.grab_links_from_text(joined, source="cli")

            threading.Thread(target=_process_cli_args, name="aether-cli-args", daemon=True).start()
        return 0
