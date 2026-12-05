"""In-app WebKitGTK 6.0 verification browser & automatic download interceptor."""

from __future__ import annotations

import json
import os
import re
import threading
import time
import uuid
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

from .cookies import clear_capture_cookies, save_capture_cookies
from .debrid import is_debrid_only_host
from .host_resolvers import is_file_host
from .link_analyzer import is_ad_shortener_host, is_media_host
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


_SECOND_LEVEL_TLDS = {"co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "net.au", "co.nz", "co.jp", "com.br"}
_ALLOWED_AUTH_CHALLENGE_SUFFIXES = (
    "cloudflare.com",
    "challenges.cloudflare.com",
    "hcaptcha.com",
    "recaptcha.net",
    "google.com",
    "gstatic.com",
    "googleapis.com",
    "googleusercontent.com",
    "microsoftonline.com",
    "live.com",
)

_KNOWN_AD_DOMAIN_SUFFIXES = (
    "popads.net",
    "popcash.net",
    "propellerads.com",
    "exoclick.com",
    "hilltopads.net",
    "monetag.com",
    "acscdn.com",
    "onclickalgo.com",
    "doubleclick.net",
    "googlesyndication.com",
    "adnxs.com",
    "juicyads.com",
    "trafficjunky.com",
)


def is_known_ad_url(url: str) -> bool:
    """Return True when url points to a known popunder / ad-redirect host."""
    host = (urlparse(url or "").hostname or "").lower()
    if not host:
        return False
    if any(host == dom or host.endswith(f".{dom}") for dom in _KNOWN_AD_DOMAIN_SUFFIXES):
        return True
    if re.search(r"(?:^|\.)[a-z0-9]{7,}\.(?:shop|click|top|buzz)$", host):
        return True
    return False


def should_use_hidden_first(url: str, error_text: str = "") -> bool:
    """Return False when a URL requires visible rendering (Cloudflare/CAPTCHA/shorteners); True only for plain JS pages."""
    if not url:
        return False
    if is_ad_shortener_host(url) or is_debrid_only_host(url):
        return False
    low_err = (error_text or "").lower()
    vis_markers = (
        "cloudflare",
        "captcha",
        "turnstile",
        "human",
        "anti-bot",
        "sign-in",
        "sign in",
        "quota",
        "redirect",
        "verification",
    )
    if any(m in low_err for m in vis_markers):
        return False
    host = (urlparse(url).hostname or "").lower()
    if any(h in host for h in ("workupload.com", "buzzheavier.com", "1fichier.com", "krakenfiles.com", "drive.google.com")):
        return False
    return True


def _registrable_domain(hostname: str) -> str:
    host = (hostname or "").strip().lower().rstrip(".")
    parts = [p for p in host.split(".") if p]
    if len(parts) <= 2:
        return host
    tail2 = ".".join(parts[-2:])
    if tail2 in _SECOND_LEVEL_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return tail2


def is_allowed_capture_navigation(target_url: str, base_url: str) -> bool:
    """Allow same-site redirects and human-verification/auth origins; block third-party ad popups."""
    clean = (target_url or "").strip()
    if not clean or clean.startswith("about:"):
        return True
    parsed = urlparse(clean)
    scheme = (parsed.scheme or "").lower()
    if scheme in ("blob", "data"):
        return True
    if scheme not in ("http", "https"):
        return False
    host = (parsed.hostname or "").lower()
    if not host:
        return False
    if any(host == dom or host.endswith(f".{dom}") for dom in _ALLOWED_AUTH_CHALLENGE_SUFFIXES):
        return True
    base_host = (urlparse(base_url or "").hostname or "").lower()
    if not base_host:
        return True
    return _registrable_domain(host) == _registrable_domain(base_host)


CONTENT_BLOCKER_RULES_JSON = json.dumps(
    [
        {"trigger": {"url-filter": ".*fundingchoicesmessages\\.google\\.com.*"}, "action": {"type": "block"}},
        {"trigger": {"url-filter": ".*quantcast\\.mgr\\.consensu\\.org.*"}, "action": {"type": "block"}},
        {"trigger": {"url-filter": ".*cdn\\.cookielaw\\.org.*"}, "action": {"type": "block"}},
        {"trigger": {"url-filter": ".*sdk\\.privacy-center\\.org.*"}, "action": {"type": "block"}},
        {"trigger": {"url-filter": ".*pagead2\\.googlesyndication\\.com.*"}, "action": {"type": "block"}},
        {"trigger": {"url-filter": ".*doubleclick\\.net.*"}, "action": {"type": "block"}},
        {"trigger": {"url-filter": ".*adnxs\\.com.*"}, "action": {"type": "block"}},
        {"trigger": {"url-filter": ".*popads\\.net.*"}, "action": {"type": "block"}},
        {"trigger": {"url-filter": ".*popcash\\.net.*"}, "action": {"type": "block"}},
        {"trigger": {"url-filter": ".*propellerads\\.com.*"}, "action": {"type": "block"}},
        {"trigger": {"url-filter": ".*exoclick\\.com.*"}, "action": {"type": "block"}},
        {"trigger": {"url-filter": ".*hilltopads\\.net.*"}, "action": {"type": "block"}},
        {"trigger": {"url-filter": ".*monetag\\.com.*"}, "action": {"type": "block"}},
        {"trigger": {"url-filter": ".*acscdn\\.com.*"}, "action": {"type": "block"}},
        {"trigger": {"url-filter": ".*onclickalgo\\.com.*"}, "action": {"type": "block"}},
    ]
)

CMP_HIDE_CSS = """
.fc-consent-root,
#qc-cmp2-container,
.qc-cmp2-container,
#onetrust-consent-sdk,
#didomi-host,
.osano-cm-window {
    display: none !important;
    visibility: hidden !important;
    pointer-events: none !important;
}
html, body {
    overflow: auto !important;
}
"""

CMP_AUTO_REJECT_JS = """
(() => {
  const clickReject = () => {
    const els = document.querySelectorAll('button, a, [role="button"]');
    for (const el of els) {
      const txt = (el.innerText || el.textContent || '').trim().toLowerCase();
      if (txt === 'do not consent' || txt === 'reject all' || txt === 'decline all') {
        try { el.click(); return true; } catch (_) {}
      }
    }
    return false;
  };
  if (!clickReject()) {
    setTimeout(clickReject, 400);
    setTimeout(clickReject, 1200);
  }
})();
"""

HIDDEN_PROBE_JS = """
(() => {
  const gateSelector = [
    'iframe[src*="challenges.cloudflare.com"]',
    'iframe[src*="turnstile"]',
    'iframe[src*="hcaptcha"]',
    'iframe[src*="recaptcha"]',
    '.cf-turnstile',
    '.h-captcha',
    '.g-recaptcha',
    '#cf-challenge-running',
    'input[type="password"]'
  ].join(',');
  if (document.querySelector(gateSelector)) {
    return JSON.stringify({ state: 'human_gate', reason: 'human_verification' });
  }
  const txt = ((document.title || '') + '\\n' + (document.body ? (document.body.innerText || '') : '').slice(0, 8000)).toLowerCase();
  const gatePhrases = [
    'verify you are human',
    'are you a human',
    'checking your browser',
    'just a moment',
    'complete the captcha',
    'too many users have viewed',
    'download quota exceeded',
    'sign in with google',
    'you need access'
  ];
  for (const phrase of gatePhrases) {
    if (txt.includes(phrase)) {
      return JSON.stringify({ state: 'human_gate', reason: 'human_verification' });
    }
  }
  if (window.__aetherAutoClicked) {
    return JSON.stringify({ state: 'already_clicked', reason: 'waiting_for_download' });
  }
  const isVisible = (el) => {
    if (!el || el.hasAttribute('hidden')) return false;
    let cur = el;
    while (cur && cur.nodeType === 1) {
      const style = window.getComputedStyle(cur);
      if (!style || style.display === 'none' || style.visibility === 'hidden' || Number(style.opacity || '1') === 0) {
        return false;
      }
      cur = cur.parentElement;
    }
    return true;
  };
  const sameSite = (el) => {
    if (!el || el.tagName !== 'A') return true;
    const href = (el.getAttribute('href') || '').trim();
    if (!href || href.startsWith('#') || href.startsWith('javascript:')) return true;
    try {
      const u = new URL(href, window.location.href);
      const a = (u.hostname || '').toLowerCase();
      const b = (window.location.hostname || '').toLowerCase();
      if (!a || !b || a === b) return true;
      const tailA = a.split('.').slice(-2).join('.');
      const tailB = b.split('.').slice(-2).join('.');
      return tailA === tailB;
    } catch (_) {
      return false;
    }
  };
  const prioritySelectors = [
    'a[hx-get*="/download"], button[hx-get*="/download"]',
    'a#download-btn, a#downloadButton, button#download-btn, button#downloadButton, a.download-btn, a[download], a#uc-download-link',
    'form#download-form button[type="submit"], form#download-form input[type="submit"]'
  ];
  for (const sel of prioritySelectors) {
    const nodes = document.querySelectorAll(sel);
    for (const el of nodes) {
      if (isVisible(el) && sameSite(el)) {
        window.__aetherAutoClicked = true;
        el.click();
        return JSON.stringify({ state: 'clicked', reason: 'auto_clicked_download' });
      }
    }
  }
  const labels = new Set(['download', 'download now', 'download file', 'direct download', 'download anyway']);
  const candidates = document.querySelectorAll('a, button, input[type="button"], input[type="submit"]');
  for (const el of candidates) {
    const rawLabel = (el.tagName === 'INPUT' ? (el.value || '') : (el.innerText || el.textContent || '')).trim().toLowerCase();
    if (labels.has(rawLabel) && isVisible(el) && sameSite(el)) {
      window.__aetherAutoClicked = true;
      el.click();
      return JSON.stringify({ state: 'clicked', reason: 'auto_clicked_download' });
    }
  }
  return JSON.stringify({ state: 'no_button', reason: 'no_download_button' });
})();
"""


def classify_hidden_probe_action(raw_json: str) -> str:
    """Map hidden DOM probe result JSON into 'reveal', 'wait_download', or 'retry_or_reveal'."""
    try:
        data = json.loads(raw_json) if raw_json else {}
    except Exception:
        return "retry_or_reveal"
    state = str(data.get("state") or "")
    if state == "human_gate":
        return "reveal"
    if state in ("clicked", "already_clicked"):
        return "wait_download"
    return "retry_or_reveal"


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
        on_load_finished: Any = None,
        on_unwrapped_url: Any = None,
    ) -> None:
        self._on_close = on_close
        self._on_load_finished = on_load_finished
        self._on_unwrapped_url = on_unwrapped_url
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
        settings.set_user_agent(USER_AGENT)
        settings.set_javascript_can_open_windows_automatically(False)
        settings.set_enable_developer_extras(False)

        ucm = WebKit.UserContentManager()
        try:
            ucm.add_style_sheet(
                WebKit.UserStyleSheet(
                    CMP_HIDE_CSS,
                    WebKit.UserContentInjectedFrames.TOP_FRAME,
                    WebKit.UserStyleLevel.USER,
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
        self.url_entry.connect("activate", lambda entry: self.load_url(entry.get_text()))
        self.webview.connect("notify::uri", self._on_uri_changed)
        self.webview.connect("notify::estimated-load-progress", self._on_progress_changed)
        self.webview.connect("create", self._on_create_popup)
        self.webview.connect("decide-policy", self._on_decide_policy)
        self.webview.connect("load-changed", self._on_load_changed)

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
            and not is_ad_shortener_host(uri)
            and (is_file_host(uri) or is_media_host(uri) or uri.lower().startswith("magnet:"))
        ):
            self._unwrap_mode = False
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

    def _on_create_popup(self, _wv: Any, nav_action: Any) -> Any:
        # Allow same-site / verification popups inside this capture view; drop third-party ad popups
        try:
            req = nav_action.get_request()
            uri = req.get_uri() if req else ""
            if uri and is_allowed_capture_navigation(uri, self._origin_url or self.current_uri()):
                self.webview.load_uri(uri)
            elif uri:
                self._note_blocked_ad()
        except Exception:
            pass
        return None

    def _on_decide_policy(self, _wv: Any, decision: Any, decision_type: Any) -> bool:
        try:
            if decision_type == WebKit.PolicyDecisionType.NAVIGATION_ACTION:
                nav_action = decision.get_navigation_action()
                nav_type = nav_action.get_navigation_type() if nav_action else None
                req = nav_action.get_request() if nav_action else None
                uri = req.get_uri() if req else ""
                if uri and nav_type == WebKit.NavigationType.OTHER and is_known_ad_url(uri):
                    decision.ignore()
                    self._note_blocked_ad()
                    return True
            elif decision_type == WebKit.PolicyDecisionType.RESPONSE:
                resp = decision.get_response()
                uri = resp.get_uri() if resp else ""
                mime = str(resp.get_mime_type() or "").lower() if resp else ""
                hdrs = resp.get_http_headers() if resp else None
                cdisp = ""
                if hdrs is not None and hasattr(hdrs, "get_one"):
                    cdisp = str(hdrs.get_one("Content-Disposition") or "").lower()
                if "attachment" in cdisp or (not decision.is_mime_type_supported() and uri):
                    decision.download()
                    return True
                base = self._origin_url or self.current_uri()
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
            self.webview.load_uri(clean)

    def _on_load_changed(self, _wv: Any, load_event: Any) -> None:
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
            self.webview.evaluate_javascript(HIDDEN_PROBE_JS, -1, None, None, None, _done)
        except Exception:
            on_result("")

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
        self._hidden_mode = False
        self._reveal_timer_id: int | None = None
        self._settle_timer_id: int | None = None

    def _cancel_hidden_timers(self) -> None:
        if GLib is None:
            self._reveal_timer_id = None
            self._settle_timer_id = None
            return
        for attr in ("_reveal_timer_id", "_settle_timer_id"):
            tid = getattr(self, attr, None)
            if tid is not None:
                try:
                    GLib.source_remove(tid)
                except Exception:
                    pass
                setattr(self, attr, None)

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
        hidden_first: bool = False,
        unwrap_mode: bool = False,
    ) -> None:
        if WebKit is None or Gtk is None:
            return
        session = self._ensure_session()
        self._cancel_hidden_timers()
        effective_unwrap = bool(unwrap_mode or is_ad_shortener_host(url))
        effective_hidden = bool(hidden_first and not effective_unwrap and should_use_hidden_first(url))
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
                on_load_finished=self._on_capture_load_finished,
                on_unwrapped_url=self._on_unwrapped_url,
            )
        self._window.load_url(url, unwrap_mode=effective_unwrap)
        if effective_hidden and GLib is not None:
            self._hidden_mode = True
            self._reveal_timer_id = GLib.timeout_add(5000, self._reveal_hidden_window)
        else:
            self._hidden_mode = False
            self._window.present()

    def _on_unwrapped_url(self, final_url: str) -> None:
        self._cancel_hidden_timers()
        self._hidden_mode = False
        grabbed_id = self._context.get("grabbed_id", "")
        self.close_window()
        self.bridge.on_capture_unwrapped(grabbed_id, final_url)

    def _on_capture_load_finished(self) -> None:
        if not self._hidden_mode or self._window is None or GLib is None:
            return
        if self._settle_timer_id is not None:
            try:
                GLib.source_remove(self._settle_timer_id)
            except Exception:
                pass
        self._settle_timer_id = GLib.timeout_add(450, self._run_hidden_probe_once)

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
            if GLib is not None:
                if self._reveal_timer_id is not None:
                    try:
                        GLib.source_remove(self._reveal_timer_id)
                    except Exception:
                        pass
                self._reveal_timer_id = GLib.timeout_add(3500, self._reveal_hidden_window)
            return
        if GLib is not None:
            if self._reveal_timer_id is not None:
                try:
                    GLib.source_remove(self._reveal_timer_id)
                except Exception:
                    pass
            self._reveal_timer_id = GLib.timeout_add(1500, self._reveal_hidden_window)
        else:
            self._reveal_hidden_window()

    def _reveal_hidden_window(self) -> bool:
        self._cancel_hidden_timers()
        self._hidden_mode = False
        if self._window is not None:
            self._window.present()
        return False

    def _export_session_cookies(self, uri: str) -> None:
        if WebKit is None or self._session is None or not uri:
            return
        try:
            cookie_mgr = self._session.get_cookie_manager()

            def _on_all_cookies(cm: Any, res: Any) -> None:
                try:
                    raw_cookies = cm.get_cookies_finish(res) or []
                    exported: list[dict[str, Any]] = []
                    for c in raw_cookies:
                        exp_obj = c.get_expires() if hasattr(c, "get_expires") else None
                        exp_ts = 0
                        if exp_obj is not None and hasattr(exp_obj, "to_unix"):
                            try:
                                exp_ts = int(exp_obj.to_unix())
                            except Exception:
                                exp_ts = 0
                        exported.append(
                            {
                                "domain": c.get_domain() if hasattr(c, "get_domain") else "",
                                "path": c.get_path() if hasattr(c, "get_path") else "/",
                                "name": c.get_name() if hasattr(c, "get_name") else "",
                                "value": c.get_value() if hasattr(c, "get_value") else "",
                                "secure": bool(c.get_secure()) if hasattr(c, "get_secure") else False,
                                "http_only": bool(c.get_http_only()) if hasattr(c, "get_http_only") else False,
                                "expires": exp_ts,
                            }
                        )
                    if exported:
                        save_capture_cookies(exported)
                except Exception:
                    pass

            cookie_mgr.get_cookies(uri, None, _on_all_cookies)
        except Exception:
            pass

    def _on_window_closed(self) -> None:
        self._cancel_hidden_timers()
        self._hidden_mode = False
        if self._window is not None:
            self._export_session_cookies(self._window.current_uri() or self._context.get("orig_url", ""))
        self._window = None

    def close_window(self) -> None:
        self._cancel_hidden_timers()
        self._hidden_mode = False
        if self._window is not None:
            self._export_session_cookies(self._window.current_uri() or self._context.get("orig_url", ""))
            self._window.close()
            self._window = None

    def clear_session_data(self, on_done: Any = None) -> None:
        clear_capture_cookies()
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
        self._cancel_hidden_timers()
        self._hidden_mode = False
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
                exported: list[dict[str, Any]] = []
                for c in cookies:
                    cname = c.get_name() if hasattr(c, "get_name") else getattr(c, "name", "")
                    cval = c.get_value() if hasattr(c, "get_value") else getattr(c, "value", "")
                    if cname:
                        pairs.append(f"{cname}={cval}")
                        exp_obj = c.get_expires() if hasattr(c, "get_expires") else None
                        exp_ts = 0
                        if exp_obj is not None and hasattr(exp_obj, "to_unix"):
                            try:
                                exp_ts = int(exp_obj.to_unix())
                            except Exception:
                                exp_ts = 0
                        exported.append(
                            {
                                "domain": c.get_domain() if hasattr(c, "get_domain") else "",
                                "path": c.get_path() if hasattr(c, "get_path") else "/",
                                "name": cname,
                                "value": cval,
                                "secure": bool(c.get_secure()) if hasattr(c, "get_secure") else False,
                                "http_only": bool(c.get_http_only()) if hasattr(c, "get_http_only") else False,
                                "expires": exp_ts,
                            }
                        )
                if exported:
                    save_capture_cookies(exported)
                cookie_hdr = "; ".join(pairs)
            except Exception:
                cookie_hdr = ""
            if cap_state.get("referer"):
                self._export_session_cookies(cap_state["referer"])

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
