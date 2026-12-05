"""In-app WebKitGTK 6.0 verification browser & automatic download interceptor."""

from __future__ import annotations

import os
import threading
import time
import uuid
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .models import DownloadItem
from .net_utils import (
    USER_AGENT,
    filename_from_url,
    infer_category,
    probe_http,
    sanitize_filename,
)
from .platform_utils import data_home
from .quotas import host_key_from_url

if TYPE_CHECKING:
    from .bridge import Bridge

try:
    import gi

    gi.require_version("Gtk", "4.0")
    gi.require_version("Gdk", "4.0")
    gi.require_version("WebKit", "6.0")
    from gi.repository import Gio, GLib, Gtk, WebKit
except Exception:  # pragma: no cover - headless fallback when GTK display/typelibs are absent
    Gio = None  # type: ignore[assignment]
    GLib = None  # type: ignore[assignment]
    Gtk = None  # type: ignore[assignment]
    WebKit = None  # type: ignore[assignment]


def should_handoff_to_http(probe_info: dict[str, Any] | None) -> bool:
    """Decide whether a captured WebKit download can safely hand off to the 16-chunk HTTP engine."""
    if not probe_info:
        return False
    if int(probe_info.get("status_code") or 500) >= 400:
        return False
    if probe_info.get("is_html"):
        return False
    return bool(probe_info.get("supports_range") or int(probe_info.get("content_length") or 0) > 0)


def _session_dirs() -> tuple[str, str]:
    data_dir = data_home() / "aether-dl" / "web-session"
    cache_base = Path(os.environ.get("XDG_CACHE_HOME") or (Path.home() / ".cache")) / "aether-dl" / "web-session"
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
    ) -> None:
        self._on_close = on_close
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

        root_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)

        banner = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        banner.set_margin_start(12)
        banner.set_margin_end(12)
        banner.set_margin_top(8)
        banner.set_margin_bottom(8)
        banner_lbl = Gtk.Label(
            label="Complete any Cloudflare / CAPTCHA verification and click the site's Download button — AetherDL will capture the transfer automatically."
        )
        banner_lbl.set_wrap(True)
        banner_lbl.set_xalign(0.0)
        banner_lbl.set_hexpand(True)
        banner.append(banner_lbl)
        root_box.append(banner)

        self.progress_bar = Gtk.ProgressBar()
        self.progress_bar.set_visible(False)
        root_box.append(self.progress_bar)

        settings = WebKit.Settings()
        settings.set_user_agent(USER_AGENT)
        settings.set_javascript_can_open_windows_automatically(True)
        settings.set_enable_developer_extras(False)

        self.webview = WebKit.WebView(network_session=session, settings=settings)
        self.webview.set_vexpand(True)
        self.webview.set_hexpand(True)
        root_box.append(self.webview)
        self.win.set_child(root_box)

        self.btn_back.connect("clicked", lambda *_: self.webview.go_back())
        self.btn_fwd.connect("clicked", lambda *_: self.webview.go_forward())
        self.btn_reload.connect("clicked", lambda *_: self.webview.reload())
        self.url_entry.connect("activate", lambda entry: self.load_url(entry.get_text()))
        self.webview.connect("notify::uri", self._on_uri_changed)
        self.webview.connect("notify::estimated-load-progress", self._on_progress_changed)
        self.webview.connect("create", self._on_create_popup)

    def _on_uri_changed(self, wv: Any, _pspec: Any) -> None:
        uri = wv.get_uri() or ""
        if uri and uri != self.url_entry.get_text():
            self.url_entry.set_text(uri)
        self.btn_back.set_sensitive(bool(wv.can_go_back()))
        self.btn_fwd.set_sensitive(bool(wv.can_go_forward()))

    def _on_progress_changed(self, wv: Any, _pspec: Any) -> None:
        prog = float(wv.get_estimated_load_progress() or 0.0)
        if 0.0 < prog < 1.0:
            self.progress_bar.set_fraction(prog)
            self.progress_bar.set_visible(True)
        else:
            self.progress_bar.set_visible(False)

    def _on_create_popup(self, _wv: Any, nav_action: Any) -> Any:
        # Keep window.open() / target="_blank" download triggers inside this capture view
        try:
            req = nav_action.get_request()
            uri = req.get_uri() if req else ""
            if uri:
                self.webview.load_uri(uri)
        except Exception:
            pass
        return None

    def _handle_close_request(self, *_args: object) -> bool:
        self._on_close()
        return False

    def load_url(self, url: str) -> None:
        clean = url.strip()
        if clean and "://" not in clean:
            clean = "https://" + clean
        if clean:
            self.url_entry.set_text(clean)
            self.webview.load_uri(clean)

    def present(self) -> None:
        self.win.present()

    def is_visible(self) -> bool:
        return bool(self.win.get_visible())

    def current_uri(self) -> str:
        return str(self.webview.get_uri() or self.url_entry.get_text() or "")

    def close(self) -> None:
        try:
            self.win.close()
        except Exception:
            pass


class CaptureSessionManager:
    """Manages one persistent WebKit NetworkSession + capture window + automatic download handoff."""

    def __init__(self, parent_window: Any, bridge: "Bridge") -> None:
        self.parent_window = parent_window
        self.bridge = bridge
        self._session: Any = None
        self._window: AetherCaptureWindow | None = None
        self._context: dict[str, str] = {}
        self._live_downloads: dict[str, dict[str, Any]] = {}
        self._lock = threading.RLock()

    def _ensure_session(self) -> Any:
        if self._session is None:
            data_dir, cache_dir = _session_dirs()
            self._session = WebKit.NetworkSession.new(data_dir, cache_dir)
            self._session.connect("download-started", self._on_download_started)
        return self._session

    def is_window_open(self) -> bool:
        return self._window is not None and self._window.is_visible()

    def open_url(
        self,
        url: str,
        *,
        save_dir: str = "",
        grabbed_id: str = "",
        replace_download_id: str = "",
    ) -> None:
        if WebKit is None or Gtk is None:
            return
        session = self._ensure_session()
        self._context = {
            "orig_url": url,
            "save_dir": save_dir or self.bridge.settings.download_dir,
            "grabbed_id": grabbed_id,
            "replace_download_id": replace_download_id,
        }
        if self._window is None:
            self._window = AetherCaptureWindow(
                self.parent_window,
                session,
                on_close=self._on_window_closed,
            )
        self._window.load_url(url)
        self._window.present()

    def _on_window_closed(self) -> None:
        self._window = None

    def close_window(self) -> None:
        if self._window is not None:
            self._window.close()
            self._window = None

    def clear_session_data(self, on_done: Any = None) -> None:
        if WebKit is None:
            if on_done:
                on_done()
            return
        session = self._ensure_session()
        wdm = session.get_website_data_manager()

        def _finished(_wdm: Any, res: Any) -> None:
            try:
                _wdm.clear_finish(res)
            except Exception:
                pass
            if on_done:
                on_done()

        wdm.clear(WebKit.WebsiteDataTypes.ALL, 0, None, _finished)

    def _on_download_started(self, _session: Any, wk_dl: Any) -> None:
        ctx = dict(self._context or {})
        cap_id = uuid.uuid4().hex[:10]
        referer = self._window.current_uri() if self._window is not None else ctx.get("orig_url", "")
        cap_state: dict[str, Any] = {
            "id": cap_id,
            "wk_dl": wk_dl,
            "orig_url": ctx.get("orig_url", "") or referer,
            "save_dir": Path(ctx.get("save_dir") or self.bridge.settings.download_dir),
            "grabbed_id": ctx.get("grabbed_id", ""),
            "replace_download_id": ctx.get("replace_download_id", ""),
            "referer": referer,
            "final_url": "",
            "filename": "",
            "mime": "",
            "total_bytes": 0,
            "part_path": None,
            "target_path": None,
            "handoff_mode": "probing",
            "finished_early": False,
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
        total_bytes = int(resp.get_content_length() or 0) if resp else 0
        mime = str(resp.get_mime_type() or "") if resp else ""
        sugg = suggested or (resp.get_suggested_filename() if resp else "") or filename_from_url(final_url, mime)
        fname = sanitize_filename(sugg, "capture_download")

        save_dir: Path = cap_state["save_dir"]
        save_dir.mkdir(parents=True, exist_ok=True)
        target_path = save_dir / fname
        part_path = save_dir / f"{fname}.{cap_state['id']}.aetherpart"

        cap_state["final_url"] = final_url
        cap_state["filename"] = fname
        cap_state["mime"] = mime
        cap_state["total_bytes"] = total_bytes
        cap_state["target_path"] = target_path
        cap_state["part_path"] = part_path

        wk_dl.set_allow_overwrite(True)
        wk_dl.set_destination(str(part_path))

        # Fetch WebKit cookies asynchronously, then decide fast HTTP handoff vs live WebKit stream
        cookie_mgr = self._ensure_session().get_cookie_manager()

        def _on_cookies(cm: Any, res: Any) -> None:
            cookie_hdr = ""
            try:
                cookies = cm.get_cookies_finish(res) or []
                pairs = []
                for c in cookies:
                    cname = c.get_name() if hasattr(c, "get_name") else getattr(c, "name", "")
                    cval = c.get_value() if hasattr(c, "get_value") else getattr(c, "value", "")
                    if cname:
                        pairs.append(f"{cname}={cval}")
                cookie_hdr = "; ".join(pairs)
            except Exception:
                cookie_hdr = ""

            threading.Thread(
                target=self._probe_and_route,
                args=(cap_state, cookie_hdr),
                name=f"aether-cap-probe-{cap_state['id']}",
                daemon=True,
            ).start()

        cookie_mgr.get_cookies(final_url, None, _on_cookies)
        return True

    def _probe_and_route(self, cap_state: dict[str, Any], cookie_header: str) -> None:
        final_url = cap_state["final_url"]
        extra_headers: dict[str, str] = {"User-Agent": USER_AGENT}
        if cap_state["referer"]:
            extra_headers["Referer"] = cap_state["referer"]
        if cookie_header:
            extra_headers["Cookie"] = cookie_header

        probe_info: dict[str, Any] | None = None
        try:
            probe_info = probe_http(final_url, extra_headers=extra_headers, user_agent=USER_AGENT)
        except Exception:
            probe_info = None

        with self._lock:
            if cap_state["cancelled"]:
                return
            finished_early = cap_state["finished_early"]
            if not finished_early and should_handoff_to_http(probe_info):
                cap_state["handoff_mode"] = "http"
                route_mode = "http"
            else:
                cap_state["handoff_mode"] = "webkit"
                route_mode = "webkit"

        if route_mode == "http" and probe_info is not None:
            dl_item = self._build_download_item(
                cap_state,
                engine="http",
                resolved_url=str(probe_info.get("resolved_url") or final_url),
                filename=sanitize_filename(str(probe_info.get("filename") or cap_state["filename"])),
                size_bytes=max(int(probe_info.get("content_length") or 0), cap_state["total_bytes"]),
                supports_range=bool(probe_info.get("supports_range")),
                extra_headers=extra_headers,
            )

            def _do_http_handoff() -> bool:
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
                with self._lock:
                    self._live_downloads.pop(cap_state["id"], None)
                self.close_window()
                self.bridge.on_capture_completed(
                    cap_state["grabbed_id"],
                    cap_state["replace_download_id"],
                )
                self.bridge.downloader.enqueue_items([dl_item])
                self.bridge.emit_event(
                    "toast",
                    {
                        "type": "success",
                        "title": "Captured & Downloading",
                        "message": f"{dl_item.filename} handed off to 16-chunk engine.",
                    },
                )
                return False

            GLib.idle_add(_do_http_handoff)
            return

        # Keep live WebKit.Download streaming (CDN requires browser TLS/session or finished early)
        dl_item = self._build_download_item(
            cap_state,
            engine="webkit",
            resolved_url=final_url,
            filename=cap_state["filename"],
            size_bytes=cap_state["total_bytes"],
            supports_range=False,
            extra_headers=extra_headers,
        )
        cap_state["dl_item"] = dl_item
        cap_state["target_path"] = Path(dl_item.save_dir) / dl_item.filename

        def _cancel_webkit() -> None:
            with self._lock:
                cap_state["cancelled"] = True
            GLib.idle_add(cap_state["wk_dl"].cancel)

        self.bridge.downloader.register_webkit_download(dl_item, _cancel_webkit)

        def _finish_ui_switch() -> bool:
            self.close_window()
            self.bridge.on_capture_completed(
                cap_state["grabbed_id"],
                cap_state["replace_download_id"],
            )
            if finished_early:
                self.bridge.downloader.finish_webkit_download(
                    dl_item.id,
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
                        "message": f"Downloading {dl_item.filename} directly via WebKit session.",
                    },
                )
            return False

        GLib.idle_add(_finish_ui_switch)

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
        orig_url = cap_state["orig_url"] or resolved_url
        hkey = host_key_from_url(orig_url) or host_key_from_url(resolved_url)
        return DownloadItem(
            url=orig_url,
            resolved_url=resolved_url,
            filename=filename,
            package_name="Browser Capture" if not hkey else hkey.capitalize(),
            save_dir=str(cap_state["save_dir"]),
            engine=engine,
            format_id="best",
            quality_label="Captured" if engine == "http" else "WebKit Stream",
            category=infer_category(filename, cap_state.get("mime", "")),
            total_bytes=int(size_bytes),
            supports_range=supports_range,
            auto_extract=self.bridge.settings.auto_extract,
            host_key=hkey,
            extra_headers=extra_headers,
            status="queued" if engine == "http" else "downloading",
        )

    def _on_received_data(self, cap_state: dict[str, Any], data_length: int) -> None:
        now = time.monotonic()
        cap_state["bytes_received"] += int(data_length)
        win: list[tuple[float, int]] = cap_state["speed_window"]
        win.append((now, int(data_length)))
        cutoff = now - 2.0
        while win and win[0][0] < cutoff:
            win.pop(0)
        bps = sum(b for _, b in win) / 2.0

        dl_item: DownloadItem | None = cap_state.get("dl_item")
        if cap_state.get("handoff_mode") == "webkit" and dl_item is not None:
            self.bridge.downloader.update_webkit_progress(
                dl_item.id,
                cap_state["bytes_received"],
                cap_state["total_bytes"],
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
            dl_item: DownloadItem | None = cap_state.get("dl_item")
            if dl_item is not None:
                self.bridge.downloader.finish_webkit_download(
                    dl_item.id,
                    cap_state["part_path"],
                    cap_state["target_path"],
                )
            with self._lock:
                self._live_downloads.pop(cap_state["id"], None)

    def _on_failed(self, cap_state: dict[str, Any], error: Any) -> None:
        with self._lock:
            mode = cap_state["handoff_mode"]
            cancelled = cap_state["cancelled"]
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
