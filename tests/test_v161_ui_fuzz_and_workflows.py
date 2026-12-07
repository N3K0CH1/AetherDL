# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Stateful multi-language JavaScriptCore 6.0 UI workflow fuzz suite.

Boots the real ``i18n.js`` + ``app.js`` inside the JSC 6.0 mini-DOM harness for every one of the
12 shipped languages and drives seeded, randomized end-to-end workflows across Downloads (with live
mid-transfer proxy failover), the Transfer Inspector, LinkGrabber, Completed, Host Quotas (including
proxy-only route cooldowns), Settings / Proxy Pool, the Command Palette, context menus and all 8
modals. Every HTML string the app writes through ``innerHTML`` is captured and validated for broken
attributes, unescaped quotes and injected markup — both with the real translations and with an
adversarial pass that appends ``"'<x-pwn>&`` to every translated string.
"""

from __future__ import annotations

import json
import os
import random
import re
import shutil
import subprocess
import sys
import time
import unittest
import warnings
from typing import Any

try:
    import gi

    gi.require_version("JavaScriptCore", "6.0")
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore", category=DeprecationWarning, module=r"^gi\.events$")
        from gi.repository import GLib, JavaScriptCore as JSC  # noqa: E402
except Exception:  # pragma: no cover - Windows / non-JSC environments
    gi = None  # type: ignore[assignment]
    GLib = None  # type: ignore[assignment]
    JSC = None  # type: ignore[assignment]

from tests.test_frontend_jsc import (  # noqa: E402
    APP_JS_PATH,
    INDEX_HTML_PATH,
    STYLES_CSS_PATH,
    _JSC_DOM_HARNESS,
    _parse_index_html_tree,
)
from tests.test_i18n_and_ux_jsc import EXPECTED_12_LANGS, I18N_JS_PATH  # noqa: E402
from tests.ui_bundle import read_ui_app_js, read_ui_i18n_js, read_ui_styles_css  # noqa: E402

# Wrap the harness innerHTML setter so every HTML string written by app.js is captured for validation.
_HTML_CAPTURE_JS = r"""
(() => {
  const proto = Object.getPrototypeOf(document.body);
  const desc = Object.getOwnPropertyDescriptor(proto, "innerHTML");
  globalThis.__HTML_LOG__ = new Set();
  Object.defineProperty(proto, "innerHTML", {
    configurable: true,
    get: desc.get,
    set(v) {
      const s = String(v ?? "");
      if (s.indexOf("<") !== -1) globalThis.__HTML_LOG__.add(s);
      desc.set.call(this, v);
    },
  });
})();
"""

ADVERSARIAL_SUFFIX = ' "\u2019\'<x-pwn data-z="1">&amp;'

_TAG_RE = re.compile(r"<(/?)([a-zA-Z][a-zA-Z0-9-]*)((?:[^>\"']|\"[^\"]*\"|'[^']*')*)>")
_ATTR_RE = re.compile(r"""\s*([a-zA-Z_:@][-a-zA-Z0-9_:.]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?""")
_RAW_QUOTE_EXEMPT_ATTRS = {"onerror", "style"}
_TEXT_ATTRS = {"title", "aria-label", "placeholder", "alt"}


def _validate_html_fragment(html: str) -> list[str]:
    """Return a list of human-readable problems (broken attributes, raw quotes, injected markup)."""
    problems: list[str] = []
    if "<x-pwn" in html:
        problems.append(f"unescaped translated markup injected: {html[:160]!r}")
    for m in _TAG_RE.finditer(html):
        if m.group(1):
            continue
        raw = m.group(3).rstrip()
        if raw.endswith("/"):
            raw = raw[:-1]
        pos = 0
        seen: set[str] = set()
        while pos < len(raw):
            if not raw[pos:].strip():
                break
            am = _ATTR_RE.match(raw, pos)
            if not am or am.end() == pos:
                problems.append(f"broken attribute syntax in <{m.group(2)}{raw[:120]}>: near {raw[pos:pos + 40]!r}")
                break
            name = am.group(1).lower()
            if name in seen:
                problems.append(f"duplicate attribute {name!r} in <{m.group(2)}> (truncated quote?)")
            seen.add(name)
            # Attribute must be followed by whitespace or end (catches `title="l"URL"` style truncation).
            nxt = raw[am.end():am.end() + 1]
            if nxt and not nxt.isspace():
                problems.append(f"attribute {name!r} not separated in <{m.group(2)}>: {raw[am.start():am.end() + 20]!r}")
                break
            val = am.group(2) if am.group(2) is not None else (am.group(3) if am.group(3) is not None else am.group(4))
            if am.group(3) is not None:
                problems.append(f"single-quoted attribute {name!r} in <{m.group(2)}>: {val!r}")
            if val is not None and name not in _RAW_QUOTE_EXEMPT_ATTRS:
                if "'" in val or "<" in val or ">" in val:
                    problems.append(f"unescaped quote/markup in {name}={val!r} on <{m.group(2)}>")
                if "${" in val or "[object Object]" in val:
                    problems.append(f"template leak in {name}={val!r} on <{m.group(2)}>")
                if name in _TEXT_ATTRS and val.strip() in ("undefined", "null", "NaN"):
                    problems.append(f"{name}={val!r} on <{m.group(2)}> renders a JS sentinel")
            pos = am.end()
    return problems


def _now() -> float:
    return time.time()


def _downloads(route_id: str = "direct", route_label: str = "", completed_extra: int = 0) -> list[dict[str, Any]]:
    now = _now()
    items: list[dict[str, Any]] = [
        {
            "id": "dl1", "url": "https://rapidgator.net/file/O'Brien?\"x\"=1", "filename": "O'Brien \"Live\" <b>Set</b>.mkv",
            "package_name": "L'Été \"Pack\"", "category": "video", "status": "downloading", "engine": "http",
            "downloaded_bytes": 40_000_000, "total_bytes": 100_000_000, "speed_bps": 2_000_000, "eta_seconds": 30,
            "save_dir": "/tmp/dl's", "quality_label": "Direct", "supports_range": True, "created_at": now - 50,
            "route_id": route_id, "route_label": route_label,
            "chunks": [{"id": 0, "start": 0, "end": 49_999_999, "current": 20_000_000},
                       {"id": 1, "start": 50_000_000, "end": 99_999_999, "current": 70_000_000}],
        },
        {
            "id": "dl2", "url": "https://1fichier.com/?abc", "filename": "queued 'one'.zip", "package_name": "Q",
            "category": "archive", "status": "queued", "engine": "http", "downloaded_bytes": 0, "total_bytes": 0,
            "save_dir": "/tmp", "quality_label": "Direct", "created_at": now - 40,
        },
        {
            "id": "dl3", "url": "https://mega.nz/file/x", "filename": "quota \"wait\".bin", "package_name": "M",
            "category": "other", "status": "paused", "engine": "mega", "downloaded_bytes": 5, "total_bytes": 10,
            "save_dir": "/tmp", "quality_label": "Direct", "quota_reset_at": now + 600, "created_at": now - 30,
        },
        {
            "id": "dl4", "url": "https://example.com/f", "filename": "failed's file.iso", "package_name": "F",
            "category": "software", "status": "failed", "engine": "http", "downloaded_bytes": 0, "total_bytes": 0,
            "save_dir": "/tmp", "quality_label": "Direct", "error": "HTTP 403 \"Forbidden\" <cloudflare> l'accès",
            "created_at": now - 20,
        },
        {
            "id": "dl5", "url": "https://example.com/done", "filename": "done 'ok'.rar", "package_name": "D",
            "category": "archive", "status": "completed", "engine": "http", "downloaded_bytes": 10, "total_bytes": 10,
            "save_dir": "/tmp", "quality_label": "Direct", "completed_at": now - 5, "created_at": now - 10,
            "route_id": "p_de", "route_label": "Mullvad 'DE' \"Exit\"", "sha256": "ab" * 32,
            "password_protected": True, "auto_extract": False,
        },
    ]
    for i in range(completed_extra):
        items.append({**items[-1], "id": f"dl5x{i}", "filename": f"extra {i}.rar"})
    return items


def _grabbed() -> list[dict[str, Any]]:
    return [
        {
            "id": "g1", "url": "https://youtube.com/watch?v=\"q'", "filename": "Vidéo \"d'été\".mp4",
            "package_name": "Pack \"A\" l'été", "category": "video", "status": "ready", "engine": "ytdlp",
            "selected": True, "size_bytes": 1000, "formats": [{"id": "best", "label": "Best \"4K\""}, {"id": "720p", "label": "720p"}],
            "selected_format": "best", "route_id": "p_nl", "route_label": "Mullvad 'NL'", "save_dir": "/tmp/o'x",
        },
        {
            "id": "g2", "url": "https://example.com/b", "filename": "b.zip", "package_name": "Pack \"A\" l'été",
            "category": "archive", "status": "ready", "engine": "http", "selected": False, "size_bytes": 50,
        },
        {
            "id": "g3", "url": "https://bad.example/\"x'", "filename": "", "package_name": "Errors",
            "category": "other", "status": "error", "engine": "http", "error": "Turnstile \"challenge\" l'hôte",
            "can_open_browser": True,
        },
    ]


def _proxies(n: int = 2) -> list[dict[str, Any]]:
    out = []
    for i in range(n):
        out.append({
            "id": f"p{i}", "label": f"Mullvad 'N{i}' \"x\"", "scheme": "socks5h", "host": f"10.0.0.{i + 1}",
            "port": 1080, "enabled": True, "healthy": True, "last_ip": f"1.2.3.{i}", "last_latency_ms": 40 + i,
        })
    return out


def _quota_snapshot(proxy_only_legacy: bool = True) -> dict[str, Any]:
    now = _now()
    route_cd = {"route_id": "p0", "reset_at": now + 900, "remaining_seconds": 900, "exact": True,
                "exact_reset": True, "reason": "HTTP 429 \"slow down\" l'IP"}
    hosts = [
        {   # Direct idle, only a proxy route cooling, host-level reset_at left at 0 (legacy/stale snapshot).
            "host": "rapidgator", "label": "Rapidgator", "used_bytes": 0, "window_seconds": 86400,
            "soft_limit_bytes": 0, "reset_at": 0.0 if proxy_only_legacy else route_cd["reset_at"],
            "remaining_seconds": 0 if proxy_only_legacy else 900, "reason": "", "note": "IP-scoped \"free\" tier",
            "quota_scope": "ip", "route_cooldowns": [route_cd],
        },
        {
            "host": "mega", "label": "MEGA", "used_bytes": 3_000_000_000, "window_seconds": 21600,
            "soft_limit_bytes": 5_000_000_000, "reset_at": 0.0, "remaining_seconds": 0, "reason": "",
            "note": "Global", "quota_scope": "global", "route_cooldowns": [],
        },
        {
            "host": "1fichier", "label": "1fichier", "used_bytes": 0, "window_seconds": 3600, "soft_limit_bytes": 0,
            "reset_at": 0.0, "remaining_seconds": 0, "reason": "", "note": "n/a", "quota_scope": "ip",
            "route_cooldowns": [],
        },
    ]
    return {"hosts": hosts, "active_cooldowns": 1, "next_reset_seconds": 900}


@unittest.skipIf(JSC is None, "JavaScriptCore 6.0 unavailable")
class UiFuzzAndWorkflowJscTests(unittest.TestCase):
    maxDiff = None

    # ------------------------------------------------------------------ harness helpers
    def _boot(self, lang: str, adversarial: bool = False) -> JSC.Context:
        ctx = JSC.Context()
        self._ev(ctx, _JSC_DOM_HARNESS, "dom_harness")
        self._ev(ctx, _HTML_CAPTURE_JS, "html_capture")
        self._ev(ctx, "globalThis.navigator.language = 'en-US'; globalThis.navigator.languages = ['en-US'];", "nav")
        self._ev(ctx, f"globalThis.__HYDRATE_HTML__({json.dumps(_parse_index_html_tree())});", "hydrate")
        init = {
            "app": {"name": "AetherDL", "version": "1.7.1", "developer": "N3K0CH1", "tagline": ""},
            "settings": {"language": lang, "theme": "dark", "download_dir": "/tmp", "auto_extract": True,
                         "proxy_mode": "auto_rotate", "archive_passwords": ["pw'1"]},
            "downloads": _downloads(), "grabbed": _grabbed(), "proxies": _proxies(2),
            "proxy_summary": {"mode": "auto_rotate", "total_proxies": 2, "enabled_proxies": 2, "healthy_proxies": 2},
            "quotas": _quota_snapshot(), "analyzing_count": 0, "engines": [],
            "installed_packages": {"yt-dlp": "2026.3.1"}, "disk_free_bytes": 10 ** 11, "disk_total_bytes": 10 ** 12,
        }
        mocks = {
            "init": init,
            "quotas_get": _quota_snapshot(),
            "quotas_clear_cooldown": {"hosts": [], "active_cooldowns": 0, "next_reset_seconds": 0},
            "get_engines": {"engines": [{"name": "yt-dlp \"Media\"", "role": "Streams l'info", "version": "2026'1", "available": True}]},
            "check_updates": {"packages": [{"name": "yt-dlp", "role": "Media 'engine'", "current_version": "1",
                                            "latest_version": "2", "update_available": True, "status": "update_available"}]},
            "get_legal_doc": {"content": "GPL \"v3\" <text>"},
            "proxy_test": [],
        }
        self._ev(ctx, "".join(f"globalThis.__IPC_MOCK_RESPONSES__[{json.dumps(k)}] = {json.dumps(v)};" for k, v in mocks.items()), "mocks")
        self._ev(ctx, read_ui_i18n_js(), "i18n.js")
        if adversarial:
            self._ev(
                ctx,
                "(() => { const T = globalThis.AetherI18n.TRANSLATIONS; const sfx = %s;"
                " Object.keys(T).forEach((l) => Object.keys(T[l]).forEach((k) => { T[l][k] = String(T[l][k]) + sfx; })); })();"
                % json.dumps(ADVERSARIAL_SUFFIX),
                "adversarial_translations",
            )
        self._ev(ctx, read_ui_app_js(), "app.js")
        self._ev(ctx, 'document.dispatchEvent(new Event("DOMContentLoaded"));', "DOMContentLoaded")
        return ctx

    def _ev(self, ctx: JSC.Context, code: str, label: str) -> Any:
        val = ctx.evaluate(code, -1)
        exc = ctx.get_exception()
        if exc is not None:
            self.fail(f"JS exception in {label}: {exc.to_string()} (line {exc.get_line_number()})")
        return val

    def _js(self, ctx: JSC.Context, expr: str, label: str = "expr") -> Any:
        raw = self._ev(ctx, f"JSON.stringify(({expr}))", label).to_string()
        return json.loads(raw) if raw and raw != "undefined" else None

    def _html_problems(self, ctx: JSC.Context) -> list[str]:
        frags = self._js(ctx, "Array.from(globalThis.__HTML_LOG__)", "html_log")
        problems: list[str] = []
        for frag in frags:
            for p in _validate_html_fragment(frag):
                if p not in problems:
                    problems.append(p)
        return problems

    # ------------------------------------------------------------------ workflow steps
    def _step_downloads_failover(self, ctx: JSC.Context, lang: str) -> None:
        self._ev(ctx, """
          (() => {
            const H = globalThis.__AETHER_HOOK__;
            H.switchView("downloads");
            globalThis.__CARD_REF__ = document.querySelector('.dl-card[data-id="dl1"]');
            H.state.inspectedId = "dl1";
            H.renderInspector(true);
            globalThis.__INSP_BODY_REF__ = document.querySelector("#insp-route-val");
          })()""", "downloads_open")
        sequence = [("p_nl", "Mullvad NL"), ("p_de", "Mullvad DE"), ("p_nl", "Mullvad NL"), ("direct", "")]
        for rid, label in sequence:
            payload = {"downloads": _downloads(rid, label), "total_speed_bps": 2_000_000, "active_count": 1, "queued_count": 1}
            snap = self._js(ctx, f"""(() => {{
              window.AetherBridge.onEvent("downloads_updated", {json.dumps(payload)});
              const card = document.querySelector('.dl-card[data-id="dl1"]');
              const chip = card ? card.querySelector(".chip-route") : null;
              const rb = document.querySelector("#insp-route-block");
              const rv = document.querySelector("#insp-route-val");
              return {{
                sameCard: card === globalThis.__CARD_REF__,
                sameInspector: rv === globalThis.__INSP_BODY_REF__,
                chipText: chip ? chip.textContent : null,
                chipTitle: chip ? chip.getAttribute("title") : null,
                inspHidden: rb ? rb.classList.contains("hidden") : null,
                inspHtml: rv ? rv.innerHTML : null,
              }};
            }})()""", f"failover_{rid}")
            self.assertTrue(snap["sameCard"], f"[{lang}] card was rebuilt instead of patched in place on route {rid}")
            self.assertTrue(snap["sameInspector"], f"[{lang}] inspector rebuilt instead of fast-path on route {rid}")
            if rid == "direct":
                self.assertIsNone(snap["chipText"], f"[{lang}] stale Via: chip after failback to direct")
                self.assertTrue(snap["inspHidden"], f"[{lang}] inspector route block visible for direct")
                self.assertEqual(snap["inspHtml"], "")
            else:
                self.assertIn(label, snap["chipText"] or "", f"[{lang}] Via chip not updated to {label}")
                self.assertIn(label, snap["chipTitle"] or "")
                other = "Mullvad DE" if label == "Mullvad NL" else "Mullvad NL"
                self.assertNotIn(other, snap["chipText"])
                self.assertFalse(snap["inspHidden"], f"[{lang}] inspector route block hidden while proxied")
                self.assertIn(label, snap["inspHtml"])
                self.assertNotIn(other, snap["inspHtml"])

    def _step_grabber_history(self, ctx: JSC.Context, lang: str) -> None:
        snap = self._js(ctx, """(() => {
          const H = globalThis.__AETHER_HOOK__;
          H.switchView("grabber");
          H.renderGrabber(true);
          const g = document.querySelectorAll("#grabber-list [data-grab-id]").length;
          H.switchView("history");
          H.state.renderedHistorySig = "";
          H.renderHistory();
          const h = document.querySelectorAll("#history-list [data-history-card]").length;
          return { g, h };
        })()""", "grabber_history")
        self.assertEqual(snap["g"], 3, f"[{lang}] LinkGrabber rows missing")
        self.assertEqual(snap["h"], 1, f"[{lang}] Completed rows missing")

    def _step_quotas_proxy_only(self, ctx: JSC.Context, lang: str) -> None:
        snap = self._js(ctx, """(() => {
          const H = globalThis.__AETHER_HOOK__;
          H.state.quotas = globalThis.__IPC_MOCK_RESPONSES__.quotas_get;
          H.state.renderedQuotaKeys = [];
          H.switchView("quotas");
          H.state.renderedQuotaKeys = [];
          H.renderQuotasView();
          H.updateBadges();
          const card = document.querySelector('.quota-tab-card[data-quota-host="rapidgator"]');
          const badge = document.querySelector("#badge-quotas");
          const out = {
            hasCard: !!card,
            clearBtn: !!(card && card.querySelector("[data-clear-quota]")),
            countdown: !!(card && card.querySelector("[data-quota-reset]")),
            coolingPill: card && card.querySelector("[data-route-proxy-cooling]") ? card.querySelector("[data-route-proxy-cooling]").textContent : null,
            directReady: !!(card && card.querySelector('[data-qrole="routes"] .status-completed')),
            badgeText: badge ? badge.textContent : null,
            badgeHidden: badge ? badge.classList.contains("hidden") : null,
            coolCount: document.querySelector("#quota-count-cooldown").textContent,
            telemetryHidden: document.querySelector("#telemetry-quota-btn").classList.contains("hidden"),
          };
          document.querySelector('.quota-filter-pill[data-qfilter="cooldown"]').click();
          out.filtered = document.querySelectorAll("#quotas-list .quota-tab-card").map((c) => c.getAttribute("data-quota-host"));
          globalThis.__IPC_CALLS__.length = 0;
          const btn = document.querySelector('#quotas-list [data-clear-quota="rapidgator"]');
          if (btn) btn.click();
          out.ipc = globalThis.__IPC_CALLS__.filter((c) => c.action === "quotas_clear_cooldown").map((c) => c.payload);
          document.querySelector('.quota-filter-pill[data-qfilter="all"]').click();
          return out;
        })()""", "quotas")
        self.assertTrue(snap["hasCard"], f"[{lang}] rapidgator quota card missing")
        self.assertTrue(snap["clearBtn"], f"[{lang}] Clear Cooldown hidden while only proxy routes are cooling")
        self.assertTrue(snap["countdown"], f"[{lang}] card shows Ready while proxy routes cool down")
        self.assertIsNotNone(snap["coolingPill"], f"[{lang}] no proxy-route cooling pill")
        self.assertIn("1", snap["coolingPill"])
        self.assertTrue(snap["directReady"], f"[{lang}] Direct: Ready pill missing")
        self.assertEqual(snap["badgeText"], "1")
        self.assertFalse(snap["badgeHidden"])
        self.assertEqual(snap["coolCount"], "1")
        self.assertFalse(snap["telemetryHidden"], f"[{lang}] telemetry hides proxy-only cooldown")
        self.assertEqual(snap["filtered"], ["rapidgator"], f"[{lang}] Cooling Down filter drops proxy-only cooldown")
        self.assertEqual(snap["ipc"], [{"host_key": "rapidgator"}])

    def _step_proxy_clear_confirm(self, ctx: JSC.Context, lang: str) -> None:
        snap = self._js(ctx, """(() => {
          const H = globalThis.__AETHER_HOOK__;
          const t = H.t;
          const btn = () => document.querySelector("#btn-proxy-clear");
          const esc = () => document.dispatchEvent(new Event("keydown", { key: "Escape" }));
          const out = {};
          H.state.inspectedId = null; H.renderInspector(false);
          H.switchView("settings");
          H.applyProxyPayload({ proxies: globalThis.__INIT_PROXIES__ });
          globalThis.__IPC_CALLS__.length = 0;
          const idle = t("proxy.btn_clear", "Clear All");
          btn().click();
          out.armed = btn().textContent;
          out.armedClass = btn().classList.contains("btn-danger-outline");
          esc();
          out.afterEsc = btn().textContent; out.afterEscArmed = H.state.clearProxiesConfirmUntil;
          btn().click();
          H.applyProxyPayload([globalThis.__EXTRA_PROXY__], { mode: "upsert" });
          out.afterAdd = btn().textContent; out.afterAddArmed = H.state.clearProxiesConfirmUntil;
          btn().click();
          out.rearmed = btn().textContent;
          H.switchView("downloads");
          out.afterSwitch = btn().textContent; out.afterSwitchArmed = H.state.clearProxiesConfirmUntil;
          out.clearCalls = globalThis.__IPC_CALLS__.filter((c) => c.action === "proxy_clear").length;
          out.idle = idle;
          out.expectArmed2 = t("proxy.btn_clear_confirm", "Clear All ({count})?", { count: 2 });
          out.expectArmed3 = t("proxy.btn_clear_confirm", "Clear All ({count})?", { count: 3 });
          return out;
        })()""", "proxy_clear")
        self.assertEqual(snap["armed"], snap["expectArmed2"], f"[{lang}] armed label")
        self.assertTrue(snap["armedClass"])
        self.assertEqual(snap["afterEsc"], snap["idle"], f"[{lang}] Escape left Clear All armed")
        self.assertEqual(snap["afterEscArmed"], 0)
        self.assertEqual(snap["afterAdd"], snap["idle"], f"[{lang}] adding a proxy kept stale 'Clear All (2)?' armed")
        self.assertEqual(snap["afterAddArmed"], 0)
        self.assertEqual(snap["rearmed"], snap["expectArmed3"])
        self.assertEqual(snap["afterSwitch"], snap["idle"])
        self.assertEqual(snap["afterSwitchArmed"], 0)
        self.assertEqual(snap["clearCalls"], 0, f"[{lang}] proxy_clear fired without a confirmed second click")

    def _step_palette_and_context_menus(self, ctx: JSC.Context, lang: str) -> None:
        snap = self._js(ctx, """(() => {
          const H = globalThis.__AETHER_HOOK__;
          const out = {};
          H.openCommandPalette();
          out.paletteItems = document.querySelectorAll("#cmd-palette-list .cmd-item").length;
          H.state.cmdPaletteQuery = "proxy";
          H.renderCommandPalette();
          out.paletteFiltered = document.querySelectorAll("#cmd-palette-list .cmd-item").length;
          H.closeCommandPalette(false);
          const ctxOn = (sel) => {
            const el = document.querySelector(sel);
            if (!el) return -1;
            document.dispatchEvent(new Event("contextmenu", { target: el, clientX: 40, clientY: 40 }));
            const cm = document.querySelector("#context-menu");
            const n = cm.classList.contains("hidden") ? 0 : cm.querySelectorAll(".ctx-item").length;
            cm.classList.add("hidden");
            return n;
          };
          H.switchView("downloads");
          H.state.renderedDownloadIds = [];
          window.AetherBridge.onEvent("downloads_updated", { downloads: globalThis.__INIT_DOWNLOADS__ });
          out.ctxDl = ctxOn('.dl-card[data-id="dl1"]');
          H.switchView("grabber"); H.renderGrabber(true);
          out.ctxGrab = ctxOn('[data-grab-id="g1"]');
          H.switchView("history"); H.state.renderedHistorySig = ""; H.renderHistory();
          out.ctxHist = ctxOn('[data-history-card][data-id="dl5"]');
          return out;
        })()""", "palette_ctx")
        self.assertGreater(snap["paletteItems"], 20, f"[{lang}] command palette empty")
        self.assertGreater(snap["paletteFiltered"], 0)
        self.assertGreater(snap["ctxDl"], 0, f"[{lang}] download context menu empty")
        self.assertGreater(snap["ctxGrab"], 0, f"[{lang}] grabber context menu empty")
        self.assertGreater(snap["ctxHist"], 0, f"[{lang}] history context menu empty")

    def _step_all_modals(self, ctx: JSC.Context, lang: str) -> None:
        opened: list[str] = []
        for cmd in ("open-about", "open-shortcuts", "open-batch-gen", "open-capture-prompt", "open-engines", "open-updater"):
            self._ev(ctx, f"""(() => {{
              globalThis.__AETHER_HOOK__.closeModal();
              document.querySelector('.menu-action[data-cmd="{cmd}"]').click();
            }})()""", f"modal_{cmd}")
            snap = self._js(ctx, """({ open: !document.querySelector("#modal-backdrop").classList.contains("hidden"),
                                       title: document.querySelector("#modal-title").textContent })""", f"modal_chk_{cmd}")
            self.assertTrue(snap["open"], f"[{lang}] modal {cmd} did not open")
            self.assertTrue(snap["title"].strip(), f"[{lang}] modal {cmd} has empty title")
            opened.append(cmd)
        # 7: legal doc (from About), 8: archive password (backend event)
        self._ev(ctx, """(() => {
          const H = globalThis.__AETHER_HOOK__;
          H.closeModal();
          document.querySelector('.menu-action[data-cmd="open-about"]').click();
          document.querySelector("#btn-about-license").click();
        })()""", "modal_legal")
        legal = self._js(ctx, '({ open: !document.querySelector("#modal-backdrop").classList.contains("hidden"), pre: (document.querySelector("#legal-doc-pre") || {}).textContent || "" })', "legal_chk")
        self.assertTrue(legal["open"])
        self.assertIn("GPL", legal["pre"])
        self._ev(ctx, """(() => {
          globalThis.__AETHER_HOOK__.closeModal();
          window.AetherBridge.onEvent("archive_password_detected", { id: "dl5", filename: "done 'ok'.rar", has_passwords: false });
        })()""", "modal_pw")
        pw = self._js(ctx, '({ open: !document.querySelector("#modal-backdrop").classList.contains("hidden"), input: !!document.querySelector("#modal-archive-pw") })', "pw_chk")
        self.assertTrue(pw["open"] and pw["input"], f"[{lang}] archive password modal did not open")
        self._ev(ctx, "globalThis.__AETHER_HOOK__.closeModal();", "modal_close")
        self.assertEqual(len(opened) + 2, 8)

    def _step_language_switch_while_armed(self, ctx: JSC.Context, lang: str, next_lang: str) -> None:
        snap = self._js(ctx, f"""(() => {{
          const H = globalThis.__AETHER_HOOK__;
          H.switchView("settings");
          document.querySelector("#btn-proxy-clear").click();
          const armedBefore = !!H.state.clearProxiesConfirmUntil;
          document.querySelector("#btn-clear-completed").click();
          window.AetherBridge.onEvent("settings_updated", {{ language: {json.dumps(next_lang)} }});
          return {{
            armedBefore,
            armedAfter: H.state.clearProxiesConfirmUntil,
            doneArmedAfter: H.state.clearDoneConfirmUntil,
            label: document.querySelector("#btn-proxy-clear").textContent,
            expect: H.t("proxy.btn_clear", "Clear All"),
            eff: globalThis.AetherI18n.getEffectiveLanguage(),
          }};
        }})()""", "lang_switch_armed")
        self.assertTrue(snap["armedBefore"])
        self.assertEqual(snap["eff"], next_lang)
        self.assertEqual(snap["armedAfter"], 0, f"[{lang}->{next_lang}] language switch left Clear All armed behind a re-translated label")
        self.assertEqual(snap["doneArmedAfter"], 0)
        self.assertEqual(snap["label"], snap["expect"], f"[{lang}->{next_lang}] Clear All label not localized")

    # ------------------------------------------------------------------ tests
    def _run_language_workflow(self, idx: int, lang: str, adversarial: bool) -> None:
        ctx = self._boot(lang, adversarial=adversarial)
        self._ev(
            ctx,
            f"globalThis.__INIT_PROXIES__ = {json.dumps(_proxies(2))};"
            f"globalThis.__EXTRA_PROXY__ = {json.dumps(_proxies(3)[2])};"
            f"globalThis.__INIT_DOWNLOADS__ = {json.dumps(_downloads())};",
            "fixtures",
        )
        eff = self._js(ctx, "globalThis.AetherI18n.getEffectiveLanguage()", "eff")
        self.assertEqual(eff, lang)
        steps = [
            self._step_downloads_failover,
            self._step_grabber_history,
            self._step_quotas_proxy_only,
            self._step_proxy_clear_confirm,
            self._step_palette_and_context_menus,
            self._step_all_modals,
        ]
        rng = random.Random(1610 + idx + (100 if adversarial else 0))
        rng.shuffle(steps)
        for step in steps:
            with self.subTest(lang=lang, adversarial=adversarial, step=step.__name__):
                step(ctx, lang)
        next_lang = EXPECTED_12_LANGS[(idx + 1) % len(EXPECTED_12_LANGS)]
        with self.subTest(lang=lang, adversarial=adversarial, step="language_switch_while_armed"):
            self._step_language_switch_while_armed(ctx, lang, next_lang)
        problems = self._html_problems(ctx)
        self.assertEqual(problems, [], f"[{lang} adversarial={adversarial}] broken HTML:\n" + "\n".join(problems[:25]))

    def test_seeded_workflows_all_12_languages_real_translations(self) -> None:
        for idx, lang in enumerate(EXPECTED_12_LANGS):
            with self.subTest(lang=lang):
                self._run_language_workflow(idx, lang, adversarial=False)

    def test_seeded_workflows_all_12_languages_adversarial_quote_translations(self) -> None:
        """Every translated string gets `"'<x-pwn>&` appended: any unescaped t() interpolation fails."""
        for idx, lang in enumerate(EXPECTED_12_LANGS):
            with self.subTest(lang=lang):
                self._run_language_workflow(idx, lang, adversarial=True)

    def test_esc_escapes_single_and_double_quotes_for_attribute_safety(self) -> None:
        ctx = self._boot("fr")
        snap = self._js(ctx, """(() => {
          const H = globalThis.__AETHER_HOOK__;
          const chip = H.routeChipHtml({ route_id: "p1", route_label: `l'URL "x" <y> & z` });
          return { chip, card: H.buildDownloadCardHtml(Object.assign({}, globalThis.__AETHER_HOOK__.state.downloads[0], { filename: `d'attente "q".bin` }), new Map()) };
        })()""", "esc")
        self.assertIn("&#39;", snap["chip"])
        self.assertIn("&quot;", snap["chip"])
        self.assertNotIn("'", re.sub(r"onerror=\"[^\"]*\"", "", snap["chip"]))
        self.assertEqual(_validate_html_fragment(snap["chip"]), [])
        self.assertEqual(_validate_html_fragment(snap["card"]), [])
        self.assertIn('title="d&#39;attente &quot;q&quot;.bin"', snap["card"])

    def test_clear_done_and_grabber_confirm_disarm_when_counts_change(self) -> None:
        ctx = self._boot("it")
        snap = self._js(ctx, f"""(() => {{
          const H = globalThis.__AETHER_HOOK__;
          H.switchView("downloads");
          const b = document.querySelector("#btn-clear-completed");
          b.click();
          const armed = H.state.clearDoneConfirmUntil > 0;
          window.AetherBridge.onEvent("downloads_updated", {{ downloads: {json.dumps(_downloads(completed_extra=2))} }});
          const afterGrow = H.state.clearDoneConfirmUntil;
          H.switchView("grabber");
          document.querySelector("#btn-grabber-clear").click();
          const gArmed = H.state.grabberClearConfirmUntil > 0;
          window.AetherBridge.onEvent("grabber_updated", {{ grabbed: {json.dumps(_grabbed() + [dict(_grabbed()[1], id="g9")])} }});
          const gAfter = H.state.grabberClearConfirmUntil;
          const ipc = globalThis.__IPC_CALLS__.filter((c) => c.action === "clear_completed" || c.action === "grabber_clear").length;
          return {{ armed, afterGrow, label: b.textContent, idle: H.t("dl.clear_done", "Clear Done"), gArmed, gAfter, ipc }};
        }})()""", "confirm_counts")
        self.assertTrue(snap["armed"])
        self.assertEqual(snap["afterGrow"], 0, "Clear Done stayed armed with a stale 'Remove N' count")
        self.assertEqual(snap["label"], snap["idle"])
        self.assertTrue(snap["gArmed"])
        self.assertEqual(snap["gAfter"], 0, "Grabber Clear stayed armed with a stale count")
        self.assertEqual(snap["ipc"], 0)

    def test_quotas_route_pill_shows_cooling_even_without_saved_proxies(self) -> None:
        ctx = self._boot("de")
        snap = self._js(ctx, """(() => {
          const H = globalThis.__AETHER_HOOK__;
          H.applyProxyPayload({ proxies: [] });
          H.state.quotas = globalThis.__IPC_MOCK_RESPONSES__.quotas_get;
          H.switchView("quotas");
          H.state.renderedQuotaKeys = [];
          H.renderQuotasView();
          const card = document.querySelector('.quota-tab-card[data-quota-host="rapidgator"]');
          const mega = document.querySelector('.quota-tab-card[data-quota-host="mega"]');
          return {
            cooling: !!card.querySelector("[data-route-proxy-cooling]"),
            proxiesReady: !!card.querySelector(".chip-route"),
            megaRoutes: mega.querySelector('[data-qrole="routes"]').innerHTML,
          };
        })()""", "quotas_no_proxies")
        self.assertTrue(snap["cooling"])
        self.assertFalse(snap["proxiesReady"], "'0 proxies ready' pill shown with an empty pool")
        self.assertEqual(snap["megaRoutes"], "", "global-cap hosts must not show route pills")

    def test_omnibar_placeholder_never_soft_wraps_mid_bracket(self) -> None:
        css = read_ui_styles_css()
        for selector in (r"#omnibar-input:placeholder-shown", r"#omnibar-input::placeholder"):
            m = re.search(rf"{selector}\s*\{{([^}}]*)\}}", css)
            self.assertIsNotNone(m, selector)
            body = m.group(1)
            self.assertRegex(body, r"white-space:\s*nowrap")
            self.assertRegex(body, r"text-overflow:\s*ellipsis")
            self.assertRegex(body, r"overflow:\s*hidden")

    def test_proxy_remove_last_item_inspector_delete_disarm_and_v161_quota_fields(self) -> None:
        ctx = self._boot("fr")
        now = _now()
        v161_quotas = {
            "hosts": [
                {
                    "host": "1fichier",
                    "label": "1fichier",
                    "used_bytes": 0,
                    "window_seconds": 3600,
                    "soft_limit_bytes": 0,
                    "reset_at": 0.0,
                    "remaining_seconds": 0,
                    "direct_reset_at": 0.0,
                    "direct_remaining_seconds": 0,
                    "proxy_cooling_count": 2,
                    "route_cooling_count": 2,
                    "earliest_reset_at": now + 420,
                    "quota_scope": "ip",
                    "note": "IP cooldown",
                }
            ],
            "active_cooldowns": 1,
            "active_route_cooldowns": 2,
            "next_reset_seconds": 420,
        }
        snap = self._js(ctx, f"""(() => {{
          const H = globalThis.__AETHER_HOOK__;
          // 1. Removing the sole remaining proxy updates #proxy-pool-badge immediately without stale summary fallback
          H.state.settings.proxy_mode = "off";
          H.applyProxyPayload({{ proxies: [{{ id: "solo", label: "Solo", scheme: "socks5h", host: "127.0.0.1", port: 9050, enabled: true, healthy: true }}] }});
          globalThis.__IPC_MOCK_RESPONSES__.proxy_remove = {{ ok: true }};
          const rmBtn = document.querySelector('#proxy-list [data-proxy-rm="solo"]');
          rmBtn.click();
          const badgeAfterRm = document.querySelector("#proxy-pool-badge").textContent;
          const directOnlyExpected = H.t("proxy.badge.direct_only", "Direct Only");
          const teleProxyHidden = document.querySelector("#telemetry-proxy-btn").classList.contains("hidden");

          // 2. Inspector 2-click Delete File confirmation disarms on Escape (keeping Inspector open) and on language change
          H.switchView("downloads");
          H.state.inspectedId = "dl1";
          H.renderInspector(true);
          document.querySelector("#btn-insp-delete-disk").click();
          const armedDel = H.state.deleteConfirmId === "dl1";
          document.dispatchEvent(new Event("keydown", {{ key: "Escape" }}));
          const disarmedByEsc = H.state.deleteConfirmId === null;
          const inspStillOpen = H.state.inspectedId === "dl1";
          document.querySelector("#btn-insp-delete-disk").click();
          window.AetherBridge.onEvent("settings_updated", {{ language: "it" }});
          const disarmedByLang = H.state.deleteConfirmId === null;

          // 3. quotas.get_snapshot() per-route fields + state.quotaFilter = "cooling" alias
          H.state.quotas = {json.dumps(v161_quotas)};
          H.switchView("quotas");
          H.state.quotaFilter = "cooling";
          H.state.renderedQuotaKeys = [];
          H.renderQuotasView();
          const coolingCard = document.querySelector('.quota-tab-card[data-quota-host="1fichier"]');
          const coolingPill = coolingCard ? coolingCard.querySelector("[data-route-proxy-cooling]") : null;
          const clearBtn = coolingCard ? coolingCard.querySelector("[data-clear-quota]") : null;

          return {{
            badgeAfterRm,
            directOnlyExpected,
            teleProxyHidden,
            armedDel,
            disarmedByEsc,
            inspStillOpen,
            disarmedByLang,
            hasCoolingCard: !!coolingCard,
            coolingAttr: coolingPill ? coolingPill.getAttribute("data-route-proxy-cooling") : null,
            hasClearBtn: !!clearBtn,
          }};
        }})()""", "extra_edges")
        self.assertEqual(snap["badgeAfterRm"], snap["directOnlyExpected"])
        self.assertTrue(snap["teleProxyHidden"])
        self.assertTrue(snap["armedDel"])
        self.assertTrue(snap["disarmedByEsc"])
        self.assertTrue(snap["inspStillOpen"])
        self.assertTrue(snap["disarmedByLang"])
        self.assertTrue(snap["hasCoolingCard"])
        self.assertEqual(snap["coolingAttr"], "2")
        self.assertTrue(snap["hasClearBtn"])

    def test_round1_verifier_regressions_proxy_zero_ms_quarantine_sync_and_inspector_swarm_route_guard(self) -> None:
        """Regression coverage for Round 1 @deep-verifier findings (#66):
        1. Untested proxy after transfer success (last_ok_at > 0, no IP/latency) shows localized 'Ready', never '0 ms'.
        2. Post-quarantine proxy (healthy=True, quarantined=False, historical last_error non-empty) counts as ready in
           getProxySummary() (telemetry & pool badge) and buildQuotaRoutesHtml() (Host Quotas 'N proxies ready').
        3. Inspector seeds data-prev-route on initial render so apostrophe route labels do zero redundant innerHTML
           writes on fast-path ticks, and localizes BitTorrent #insp-swarm-val via inspector.swarm_stats in all 12 langs.
        """
        ctx = self._boot("fr")
        now = _now()
        snap = self._js(ctx, f"""(() => {{
          const H = globalThis.__AETHER_HOOK__;
          // 1. Proxy with last_ok_at > 0, empty last_ip, null last_latency_ms -> localized "Ready" (never "0 ms")
          H.applyProxyPayload({{
            proxies: [
              {{
                id: "ok_untested",
                label: "Mullvad Exit",
                scheme: "socks5h",
                host: "10.64.0.1",
                port: 1080,
                enabled: true,
                healthy: true,
                quarantined: false,
                quarantine_remaining: 0,
                last_ip: "",
                last_latency_ms: null,
                last_ok_at: {now - 5},
                last_error: "",
              }},
              {{
                id: "recovered_q",
                label: "Recovered Node",
                scheme: "http",
                host: "10.64.0.2",
                port: 8080,
                enabled: true,
                healthy: true,
                quarantined: false,
                quarantine_remaining: 0,
                last_ip: "",
                last_latency_ms: null,
                last_ok_at: 0,
                last_error: "502 Bad Gateway (expired quarantine)",
              }},
            ],
            proxy_summary: {{ mode: "auto_rotate", total_proxies: 2, enabled_proxies: 2, healthy_proxies: 2 }},
          }});
          const okBadge = document.querySelector('#proxy-list [data-proxy-id="ok_untested"] .proxy-status-badge').textContent;
          const expectedReadyFr = H.t("quotas.ready", "Ready");
          const poolBadge = document.querySelector("#proxy-pool-badge").textContent;
          const expectedPoolFr = H.t("proxy.badge.healthy_count", "{{healthy}}/{{total}} ready", {{ healthy: 2, total: 2 }});
          const teleText = document.querySelector("#telemetry-proxy-btn").textContent;
          const expectedTeleFr = H.t("telemetry.proxy_auto", "Proxy: Auto ({{ready}} ready)", {{ ready: 2 }});

          // Host Quotas route pill must also count both healthy=true proxies even when one has historical last_error
          H.state.quotas = {{
            hosts: [
              {{
                host: "rapidgator",
                label: "Rapidgator",
                used_bytes: 0,
                window_seconds: 86400,
                soft_limit_bytes: 0,
                reset_at: {now + 300},
                remaining_seconds: 300,
                direct_reset_at: {now + 300},
                direct_remaining_seconds: 300,
                quota_scope: "ip",
                route_cooldowns: [{{ route_id: "direct", reset_at: {now + 300}, remaining_seconds: 300, exact: true, reason: "429" }}],
              }},
            ],
            active_cooldowns: 1,
            next_reset_seconds: 300,
          }};
          H.switchView("quotas");
          H.state.renderedQuotaKeys = [];
          H.renderQuotasView();
          const quotaRouteChip = document.querySelector('.quota-tab-card[data-quota-host="rapidgator"] .chip-route').textContent;
          const expectedProxiesReadyFr = H.t("quotas.proxies_ready", "{{count}} proxies ready", {{ count: 2 }});

          // 3a. Inspector apostrophe route_label: initial build seeds data-prev-route; fast-path tick preserves exact child node
          const btItem = {{
            id: "bt1",
            url: "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567",
            filename: "Ubuntu-26.04.iso",
            package_name: "Linux",
            category: "software",
            status: "downloading",
            engine: "torrent",
            downloaded_bytes: 50_000_000,
            total_bytes: 100_000_000,
            speed_bps: 4_000_000,
            upload_bps: 524_288,
            eta_seconds: 12,
            seeders: 18,
            peers: 42,
            share_ratio: 1.25,
            save_dir: "/tmp",
            quality_label: "BitTorrent",
            route_id: "p_fr",
            route_label: "Mullvad l'Île 'FR'",
          }};
          H.switchView("downloads");
          window.AetherBridge.onEvent("downloads_updated", {{ downloads: [btItem], total_speed_bps: 4_000_000, active_count: 1 }});
          H.state.inspectedId = "bt1";
          H.renderInspector(true);
          const chipBeforeTick = document.querySelector("#insp-route-val .chip-route");
          const swarmFrInit = document.querySelector("#insp-swarm-val").textContent;
          // Fast-path tick with same route_label (has apostrophes!) and updated seeders
          const btTick2 = Object.assign({{}}, btItem, {{ seeders: 25, downloaded_bytes: 60_000_000 }});
          window.AetherBridge.onEvent("downloads_updated", {{ downloads: [btTick2], total_speed_bps: 4_000_000, active_count: 1 }});
          const chipAfterSameRouteTick = document.querySelector("#insp-route-val .chip-route");
          const swarmFrFastPath = document.querySelector("#insp-swarm-val").textContent;

          // Switch across all 12 languages and verify inspector.swarm_stats localizes cleanly
          const swarmByLang = {{}};
          for (const code of {json.dumps(list(EXPECTED_12_LANGS))}) {{
            window.AetherBridge.onEvent("settings_updated", {{ language: code }});
            swarmByLang[code] = document.querySelector("#insp-swarm-val").textContent;
          }}

          return {{
            okBadge,
            expectedReadyFr,
            poolBadge,
            expectedPoolFr,
            teleText,
            expectedTeleFr,
            quotaRouteChip,
            expectedProxiesReadyFr,
            sameRouteChipNode: !!chipBeforeTick && chipBeforeTick === chipAfterSameRouteTick,
            swarmFrInit,
            swarmFrFastPath,
            swarmByLang,
          }};
        }})()""", "round1_regressions")
        self.assertNotEqual(snap["okBadge"], "0 ms")
        self.assertEqual(snap["okBadge"], snap["expectedReadyFr"])
        self.assertEqual(snap["poolBadge"], snap["expectedPoolFr"])
        self.assertEqual(snap["teleText"], snap["expectedTeleFr"])
        self.assertEqual(snap["quotaRouteChip"], snap["expectedProxiesReadyFr"])
        self.assertTrue(snap["sameRouteChipNode"], "Apostrophe route_label caused redundant innerHTML rewrite on fast-path tick")
        self.assertIn("Sources : 18", snap["swarmFrInit"])
        self.assertIn("Pairs : 42", snap["swarmFrInit"])
        self.assertIn("Sources : 25", snap["swarmFrFastPath"])
        self.assertIn("做种: 25", snap["swarmByLang"]["zh"])
        self.assertIn("シーダー: 25", snap["swarmByLang"]["ja"])
        self.assertIn("시더: 25", snap["swarmByLang"]["ko"])
        self.assertIn("Сиды: 25", snap["swarmByLang"]["ru"])
        for lang_code, txt in snap["swarmByLang"].items():
            self.assertIn("25", txt, f"[{lang_code}] missing seeders count")
            self.assertIn("42", txt, f"[{lang_code}] missing peers count")
            self.assertIn("1.25", txt, f"[{lang_code}] missing share ratio")

    def test_round2_verifier_rotating_tor_base_clamp_ready_and_cooling_count(self) -> None:
        """Round 2 @deep-verifier regression (#71):
        - Partial circuit cooldowns (`p1#tok1..2` without base `p1` clamp) keep rotating/Tor `p1` ready (`1 proxies ready`, `2` cooling).
        - Exhausted rotating/Tor proxy clamped at base (`p1` + `p1#tok1..4`) shows `0 proxies ready` (not `1`) and `4` cooling (not double-counted as `5`).
        - Adding a second healthy proxy `p2` while `p1` is base-clamped shows `1 proxies ready` and `4` cooling.
        """
        ctx = self._boot("en")
        now = _now()
        snap = self._js(ctx, f"""(() => {{
          const H = globalThis.__AETHER_HOOK__;
          const torProxy = {{
            id: "p1", label: "Local Tor", scheme: "socks5h", host: "127.0.0.1", port: 9050,
            enabled: true, healthy: true, tor_isolate: true, rotating: false,
          }};
          const secondProxy = {{
            id: "p2", label: "Mullvad SE", scheme: "socks5h", host: "10.64.0.1", port: 1080,
            enabled: true, healthy: true, tor_isolate: false, rotating: false,
          }};
          H.applyProxyPayload({{ proxies: [torProxy] }});
          H.switchView("quotas");

          const renderHost = (routeCds) => {{
            H.state.quotas = {{
              hosts: [{{
                host: "1fichier", label: "1fichier", used_bytes: 0, window_seconds: 3600, soft_limit_bytes: 0,
                reset_at: {now + 600}, remaining_seconds: 600, direct_reset_at: {now + 600}, direct_remaining_seconds: 600,
                quota_scope: "ip", route_cooldowns: routeCds,
              }}],
              active_cooldowns: 1, next_reset_seconds: 600,
            }};
            H.state.renderedQuotaKeys = [];
            H.renderQuotasView();
            const card = document.querySelector('.quota-tab-card[data-quota-host="1fichier"]');
            return {{
              readyText: card.querySelector(".chip-route").textContent,
              coolingAttr: card.querySelector("[data-route-proxy-cooling]").getAttribute("data-route-proxy-cooling"),
              coolingText: card.querySelector("[data-route-proxy-cooling]").textContent,
            }};
          }};

          const mkRc = (rid) => ({{ route_id: rid, reset_at: {now + 600}, remaining_seconds: 600, exact: true, reason: "429" }});
          const partial = renderHost([mkRc("direct"), mkRc("p1#tok1"), mkRc("p1#tok2")]);
          const clamped = renderHost([mkRc("direct"), mkRc("p1"), mkRc("p1#tok1"), mkRc("p1#tok2"), mkRc("p1#tok3"), mkRc("p1#tok4")]);
          H.applyProxyPayload({{ proxies: [torProxy, secondProxy] }});
          const withSecond = renderHost([mkRc("direct"), mkRc("p1"), mkRc("p1#tok1"), mkRc("p1#tok2"), mkRc("p1#tok3"), mkRc("p1#tok4")]);
          return {{ partial, clamped, withSecond }};
        }})()""", "round2_tor_clamp")
        self.assertEqual(snap["partial"]["readyText"], "1 proxies ready")
        self.assertEqual(snap["partial"]["coolingAttr"], "2")
        self.assertEqual(snap["clamped"]["readyText"], "0 proxies ready")
        self.assertEqual(snap["clamped"]["coolingAttr"], "4")
        self.assertEqual(snap["clamped"]["coolingText"], "4 proxy route(s) cooling")
        self.assertEqual(snap["withSecond"]["readyText"], "1 proxies ready")
        self.assertEqual(snap["withSecond"]["coolingAttr"], "4")


@unittest.skipIf(JSC is None, "JavaScriptCore 6.0 unavailable")
class HeadlessWebKitGtkWorkflowTests(unittest.TestCase):
    """Real unmapped/offscreen GTK4 + WebKitGTK 6.0 workflow & computed-style fuzz test across all 12 languages."""

    def test_real_webkitgtk6_offscreen_12_language_workflow_and_computed_styles(self) -> None:
        has_display = bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
        xvfb_bin = None if has_display else shutil.which("xvfb-run")
        if not has_display and not xvfb_bin:
            self.skipTest("No X11/Wayland display or xvfb-run available for WebKitGTK 6.0 offscreen WebView")
        if os.environ.get("_AETHER_WEBKIT_SUBPROC") != "1":
            # Run in a pristine child process so earlier tests in `unittest discover` that touch
            # WebKit before `Gtk.init_check()` never wedge WebKitGTK's process-global UIProcess.
            env = dict(os.environ)
            env["_AETHER_WEBKIT_SUBPROC"] = "1"
            cmd = [
                sys.executable,
                "-W",
                "default",
                "-m",
                "unittest",
                "tests.test_v161_ui_fuzz_and_workflows.HeadlessWebKitGtkWorkflowTests.test_real_webkitgtk6_offscreen_12_language_workflow_and_computed_styles",
            ]
            if xvfb_bin:
                cmd = [xvfb_bin, "-a", *cmd]
                env.setdefault("GDK_BACKEND", "x11")
                env.setdefault("WEBKIT_DISABLE_DMABUF_RENDERER", "1")
                env.setdefault("WEBKIT_DISABLE_COMPOSITING_MODE", "1")
                env.setdefault("LIBGL_ALWAYS_SOFTWARE", "1")
            if env.get("CI") == "true" or xvfb_bin:
                env.setdefault("WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS", "1")
            repo_root = str(INDEX_HTML_PATH.resolve().parent.parent.parent)
            proc = subprocess.run(
                cmd,
                cwd=repo_root,
                env=env,
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            combined = f"{proc.stdout}\n{proc.stderr}".strip()
            if proc.returncode == 0 and "skipped=" in combined:
                self.skipTest(combined)
            self.assertEqual(proc.returncode, 0, f"Isolated WebKitGTK6 subprocess failed:\n{combined}")
            return
        with warnings.catch_warnings():
            # Upstream PyGObject gi/events.py triggers Python 3.15 DeprecationWarning on asyncio EventLoopPolicy.
            warnings.filterwarnings("ignore", category=DeprecationWarning, module=r"^gi\.events$")
            try:
                gi.require_version("Gtk", "4.0")
                gi.require_version("WebKit", "6.0")
                from gi.repository import Gtk, WebKit
            except (ImportError, ValueError) as exc:
                self.skipTest(f"GTK4/WebKitGTK 6.0 unavailable: {exc}")
            if not Gtk.init_check():
                self.skipTest("Gtk.init_check() returned False")
            self._run_webkitgtk_workflow(WebKit)

    def _run_webkitgtk_workflow(self, WebKit: Any) -> None:
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore", category=DeprecationWarning, module=r"^gi\.events$")
            self._run_webkitgtk_workflow_inner(WebKit)

    def _run_webkitgtk_workflow_inner(self, WebKit: Any) -> None:

        init_payload = {
            "app": {"name": "AetherDL", "version": "1.7.1", "developer": "N3K0CH1", "tagline": ""},
            "settings": {
                "language": "en",
                "theme": "dark",
                "download_dir": "/tmp",
                "auto_extract": True,
                "proxy_mode": "auto_rotate",
                "archive_passwords": ["pw'1"],
            },
            "downloads": _downloads(),
            "grabbed": _grabbed(),
            "proxies": _proxies(2),
            "proxy_summary": {"mode": "auto_rotate", "total_proxies": 2, "enabled_proxies": 2, "healthy_proxies": 2},
            "quotas": _quota_snapshot(proxy_only_legacy=False),
            "analyzing_count": 0,
            "engines": [],
            "installed_packages": {"yt-dlp": "2026.3.1"},
            "disk_free_bytes": 10 ** 11,
            "disk_total_bytes": 10 ** 12,
        }
        ipc_mocks: dict[str, Any] = {
            "init": init_payload,
            "quotas_get": _quota_snapshot(proxy_only_legacy=False),
            "quotas_clear_cooldown": {"hosts": [], "active_cooldowns": 0, "active_route_cooldowns": 0, "next_reset_seconds": 0},
            "get_engines": {"engines": [{"name": "yt-dlp \"Media\"", "role": "Streams l'info", "version": "2026'1", "available": True}]},
            "check_updates": {"packages": [{"name": "yt-dlp", "role": "Media 'engine'", "current_version": "1",
                                            "latest_version": "2", "update_available": True, "status": "update_available"}]},
            "get_legal_doc": {"content": "GPL \"v3\" <text>"},
            "cookies_browsers": {"browsers": ["firefox"]},
            "proxy_test": [],
        }
        ipc_calls: list[dict[str, Any]] = []

        sess = WebKit.NetworkSession.new_ephemeral()
        ucm = WebKit.UserContentManager()
        preload_js = """
          window.__WK_ERRORS__ = [];
          window.addEventListener("error", (e) => {
            window.__WK_ERRORS__.push(String((e && e.message) || e));
          });
          window.addEventListener("unhandledrejection", (e) => {
            window.__WK_ERRORS__.push("rejection:" + String((e && e.reason) || e));
          });
          window.__AETHER_TEST_HOOK__ = (api) => { window.__AETHER_HOOK__ = api; };
        """
        ucm.add_script(
            WebKit.UserScript.new(
                preload_js,
                WebKit.UserContentInjectedFrames.TOP_FRAME,
                WebKit.UserScriptInjectionTime.START,
                None,
                None,
            )
        )
        ucm.register_script_message_handler("aether", None)
        wv = WebKit.WebView(network_session=sess, user_content_manager=ucm)

        def _on_ipc(_ucm: Any, js_val: Any) -> None:
            raw = js_val.to_string() if hasattr(js_val, "to_string") else js_val.get_js_value().to_string()
            msg = json.loads(raw)
            ipc_calls.append(msg)
            req_id = msg.get("reqId", "")
            action = msg.get("action", "")
            reply = ipc_mocks.get(action, {"ok": True})
            reply_js = f"window.AetherBridge && window.AetherBridge.onResponse({json.dumps(req_id)}, true, {json.dumps(reply)}, null);"
            wv.evaluate_javascript(reply_js, -1, None, None, None, None, None)

        ipc_hid = ucm.connect("script-message-received::aether", _on_ipc)
        loaded_flag = [False]

        def _on_load(_view: Any, ev: Any) -> None:
            if ev == WebKit.LoadEvent.FINISHED:
                loaded_flag[0] = True

        load_hid = wv.connect("load-changed", _on_load)
        gctx = GLib.MainContext.default()

        def _pump_until(pred: Any, timeout_s: float = 30.0) -> None:
            deadline = time.monotonic() + timeout_s
            while not pred() and time.monotonic() < deadline:
                gctx.iteration(True)

        def _eval_wk(expr: str, timeout_s: float = 45.0) -> Any:
            box: list[Any] = []
            err_box: list[str] = []

            def _done(obj: Any, res: Any, _ud: Any) -> None:
                try:
                    val = obj.evaluate_javascript_finish(res)
                    box.append(val.to_string() if val is not None else "null")
                except Exception as exc:  # pragma: no cover
                    err_box.append(str(exc))

            wv.evaluate_javascript(f"JSON.stringify(({expr}))", -1, None, None, None, _done, None)
            _pump_until(lambda: bool(box or err_box), timeout_s=timeout_s)
            if err_box:
                self.fail(f"WebKitGTK JS evaluation error: {err_box[0]}")
            self.assertTrue(box, "Timed out waiting for WebKitGTK evaluate_javascript")
            return json.loads(box[0]) if box[0] and box[0] != "undefined" else None

        try:
            wv.load_uri(INDEX_HTML_PATH.resolve().as_uri())
            _pump_until(lambda: loaded_flag[0], timeout_s=25.0)
            self.assertTrue(loaded_flag[0], "WebKitGTK failed to load index.html")
            _pump_until(lambda: bool(_eval_wk("Boolean(window.__AETHER_HOOK__ && window.__AETHER_HOOK__.state.booted)")), timeout_s=20.0)

            res = _eval_wk(
                f"""(() => {{
                  const H = window.__AETHER_HOOK__;
                  const langs = {json.dumps(list(EXPECTED_12_LANGS))};
                  const omnibarEl = document.querySelector("#omnibar-input");
                  omnibarEl.value = "";
                  const hostPhStyle = getComputedStyle(omnibarEl);
                  const phStyle = getComputedStyle(omnibarEl, "::placeholder");
                  omnibarEl.value = "https://example.org/a\\nhttps://example.org/b";
                  const filledWhiteSpace = getComputedStyle(omnibarEl).whiteSpace;
                  omnibarEl.value = "";
                  const computed = {{
                    textOverflow: hostPhStyle.textOverflow,
                    whiteSpace: hostPhStyle.whiteSpace,
                    overflow: hostPhStyle.overflow,
                    pseudoWhiteSpace: phStyle.whiteSpace,
                    filledWhiteSpace,
                  }};
                  const badAttrs = [];
                  const failoverChecks = [];
                  for (const lang of langs) {{
                    window.AetherBridge.onEvent("settings_updated", {{ language: lang }});
                    H.switchView("downloads");
                    const card0 = document.querySelector('.dl-card[data-id="dl1"]');
                    H.state.inspectedId = "dl1";
                    H.renderInspector(true);
                    window.AetherBridge.onEvent("downloads_updated", {{
                      downloads: {json.dumps(_downloads("p_nl", "Mullvad 'NL'"))},
                      total_speed_bps: 1500000,
                      active_count: 1,
                    }});
                    const card1 = document.querySelector('.dl-card[data-id="dl1"]');
                    const viaTxt = (card1.querySelector(".chip-route") || {{}}).textContent || "";
                    const inspRouteChip1 = document.querySelector("#insp-route-val .chip-route");
                    const inspTxt = (document.querySelector("#insp-route-val") || {{}}).textContent || "";
                    // Second fast-path tick with identical apostrophe route_label must NOT rewrite #insp-route-val innerHTML
                    window.AetherBridge.onEvent("downloads_updated", {{
                      downloads: {json.dumps(_downloads("p_nl", "Mullvad 'NL'"))},
                      total_speed_bps: 1600000,
                      active_count: 1,
                    }});
                    const inspRouteChip2 = document.querySelector("#insp-route-val .chip-route");
                    window.AetherBridge.onEvent("downloads_updated", {{
                      downloads: {json.dumps(_downloads("direct", ""))},
                      total_speed_bps: 1500000,
                      active_count: 1,
                    }});
                    const viaAfterDirect = card1.querySelector(".chip-route");
                    failoverChecks.push({{
                      lang,
                      inPlace: card0 === card1 && !!inspRouteChip1 && inspRouteChip1 === inspRouteChip2,
                      hasNl: viaTxt.includes("Mullvad 'NL'") && inspTxt.includes("Mullvad 'NL'"),
                      clearedOnDirect: viaAfterDirect === null,
                    }});

                    H.switchView("grabber");
                    H.renderGrabber(true);
                    H.switchView("history");
                    H.state.renderedHistorySig = "";
                    H.renderHistory();
                    H.state.quotas = {json.dumps(_quota_snapshot(proxy_only_legacy=False))};
                    H.switchView("quotas");
                    H.state.quotaFilter = "cooling";
                    H.state.renderedQuotaKeys = [];
                    H.renderQuotasView();
                    const rgCard = document.querySelector('.quota-tab-card[data-quota-host="rapidgator"]');
                    if (!rgCard || !rgCard.querySelector("[data-clear-quota]") || !rgCard.querySelector("[data-route-proxy-cooling]")) {{
                      badAttrs.push(lang + ":missing_proxy_quota_controls");
                    }}
                    H.state.quotaFilter = "all";
                    H.switchView("settings");
                    H.openCommandPalette();
                    H.closeCommandPalette(false);

                    for (const cmd of ["open-about", "open-shortcuts", "open-batch-gen", "open-capture-prompt", "open-engines", "open-updater"]) {{
                      H.closeModal();
                      document.querySelector('.menu-action[data-cmd="' + cmd + '"]').click();
                    }}
                    H.closeModal();

                    document.querySelectorAll("*").forEach((el) => {{
                      for (const attr of Array.from(el.attributes)) {{
                        const v = attr.value || "";
                        if (v === "undefined" || v === "NaN" || v.includes("[object Object]")) {{
                          badAttrs.push(lang + ":" + el.tagName + "[" + attr.name + "]=" + v);
                        }}
                      }}
                    }});
                  }}
                  return {{
                    computed,
                    failoverChecks,
                    badAttrs: badAttrs.slice(0, 20),
                    errors: window.__WK_ERRORS__,
                  }};
                }})()"""
            )
            self.assertEqual(res["errors"], [])
            self.assertEqual(res["badAttrs"], [])
            self.assertEqual(res["computed"]["textOverflow"], "ellipsis")
            self.assertEqual(res["computed"]["whiteSpace"], "nowrap")
            self.assertEqual(res["computed"]["overflow"], "hidden")
            self.assertEqual(res["computed"]["pseudoWhiteSpace"], "nowrap")
            self.assertNotEqual(res["computed"]["filledWhiteSpace"], "nowrap")
            self.assertEqual(len(res["failoverChecks"]), 12)
            for chk in res["failoverChecks"]:
                self.assertTrue(chk["inPlace"], f"[{chk['lang']}] WebKit card rebuilt instead of in-place patch")
                self.assertTrue(chk["hasNl"], f"[{chk['lang']}] WebKit Via: Mullvad NL missing on card/inspector")
                self.assertTrue(chk["clearedOnDirect"], f"[{chk['lang']}] WebKit stale Via chip after direct failback")
            self.assertTrue(any(c.get("action") == "init" for c in ipc_calls))
        finally:
            wv.stop_loading()
            wv.disconnect(load_hid)
            ucm.disconnect(ipc_hid)
            ucm.unregister_script_message_handler("aether", None)
            end = time.monotonic() + 0.15
            while gctx.pending() and time.monotonic() < end:
                gctx.iteration(False)
            del wv, ucm, sess


if __name__ == "__main__":
    unittest.main()
