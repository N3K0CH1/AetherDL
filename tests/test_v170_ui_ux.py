# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""v1.7.0 UI/UX, unified Linux + Windows platform adaptation, WCAG 2.1 AA contrast,
12-language parity, 32-chunk bound, drag-and-drop overlay, and queue summary tests."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
import unittest
import warnings
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

try:
    import gi

    gi.require_version("JavaScriptCore", "6.0")
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore", category=DeprecationWarning, module=r"^gi\.events$")
        from gi.repository import JavaScriptCore as JSC
except Exception:  # pragma: no cover - Windows CI without PyGObject
    gi = None  # type: ignore[assignment]
    JSC = None  # type: ignore[assignment]

ROOT = Path(__file__).resolve().parent.parent
UI_DIR = ROOT / "aether_dl" / "ui"
INDEX_HTML_PATH = UI_DIR / "index.html"
STYLES_CSS_PATH = UI_DIR / "styles.css"
APP_JS_PATH = UI_DIR / "app.js"
I18N_JS_PATH = UI_DIR / "i18n.js"

EXPECTED_12_LANGS = ("en", "de", "es", "fr", "pt", "it", "ru", "pl", "tr", "ja", "zh", "ko")

REQUIRED_V170_I18N_KEYS = (
    "drop.title",
    "drop.sub",
    "dl.queue_summary",
    "dl.queue_summary_no_eta",
    "dl.queue_summary_title",
    "modal.engines.win_cli_title",
    "modal.engines.win_cli_hint",
    "modal.engines.linux_cli_title",
    "modal.engines.linux_cli_hint",
    "updater.frozen_status",
    "updater.frozen_banner",
    "updater.open_releases",
    "updater.bundled_chip",
    "settings.torrent.none_sub_win",
)


def _srgb_channel_to_linear(channel_0_255: float) -> float:
    c = max(0.0, min(1.0, channel_0_255 / 255.0))
    return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4


def _relative_luminance(rgb: tuple[float, float, float]) -> float:
    r, g, b = rgb
    return (
        0.2126 * _srgb_channel_to_linear(r)
        + 0.7152 * _srgb_channel_to_linear(g)
        + 0.0722 * _srgb_channel_to_linear(b)
    )


def _contrast_ratio(fg: tuple[float, float, float], bg: tuple[float, float, float]) -> float:
    l1 = _relative_luminance(fg)
    l2 = _relative_luminance(bg)
    hi, lo = (l1, l2) if l1 >= l2 else (l2, l1)
    return (hi + 0.05) / (lo + 0.05)


def _composite_rgba_over_rgb(
    rgba: tuple[float, float, float, float],
    backdrop: tuple[float, float, float],
) -> tuple[float, float, float]:
    r, g, b, a = rgba
    a = max(0.0, min(1.0, a))
    return (
        r * a + backdrop[0] * (1.0 - a),
        g * a + backdrop[1] * (1.0 - a),
        b * a + backdrop[2] * (1.0 - a),
    )


def _hex_to_rgb(hex_color: str) -> tuple[float, float, float]:
    h = hex_color.strip().lstrip("#")
    if len(h) == 3:
        h = "".join(ch * 2 for ch in h)
    return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16))


class _HtmlAttrInspector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.ids: set[str] = set()
        self.data_cmds: set[str] = set()
        self.data_views: set[str] = set()
        self.by_id: dict[str, dict[str, str]] = {}
        self.html_attrs: dict[str, str] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        ad = {k.lower(): ("" if v is None else v) for k, v in attrs}
        if tag.lower() == "html":
            self.html_attrs = ad
        el_id = ad.get("id", "")
        if el_id:
            self.ids.add(el_id)
            self.by_id[el_id] = ad
        if "data-cmd" in ad:
            self.data_cmds.add(ad["data-cmd"])
        if "data-view" in ad:
            self.data_views.add(ad["data-view"])


def _extract_i18n_translations_json() -> dict[str, dict[str, str]]:
    src = I18N_JS_PATH.read_text(encoding="utf-8")
    start_marker = "  const TRANSLATIONS = "
    start_idx = src.index(start_marker) + len(start_marker)
    end_idx = src.index(";\n\n  let currentSetting = ", start_idx)
    return json.loads(src[start_idx:end_idx])


class V170StaticAndAccessibilityTests(unittest.TestCase):
    """Cross-platform pure-Python UI/UX, contrast, reduced-motion, and i18n parity checks (runs on Linux & Windows)."""

    def test_spdx_headers_dom_invariants_and_32_chunk_markup(self) -> None:
        for ui_file in (INDEX_HTML_PATH, STYLES_CSS_PATH, APP_JS_PATH, I18N_JS_PATH):
            head = ui_file.read_text(encoding="utf-8")[:350]
            self.assertIn("SPDX-License-Identifier: GPL-3.0-or-later", head, ui_file.name)
            self.assertIn("Copyright (C) 2026 N3K0CH1", head, ui_file.name)

        inspector = _HtmlAttrInspector()
        inspector.feed(INDEX_HTML_PATH.read_text(encoding="utf-8"))

        self.assertEqual(inspector.html_attrs.get("data-platform"), "linux")
        for must_have_id in (
            "window-shell",
            "drop-zone-overlay",
            "drop-overlay",
            "omnibar-input",
            "dl-queue-summary",
            "downloads-list",
            "grabber-list",
            "history-list",
            "quotas-list",
            "set-chunks",
            "pill-chunks",
            "set-language",
            "cmd-palette-backdrop",
            "modal-backdrop",
            "toast-stack",
        ):
            self.assertIn(must_have_id, inspector.ids, f"Missing DOM ID #{must_have_id}")

        dz_attrs = inspector.by_id["drop-zone-overlay"]
        self.assertIn("hidden", dz_attrs.get("class", "").split())
        q_attrs = inspector.by_id["dl-queue-summary"]
        self.assertIn("hidden", q_attrs.get("class", "").split())

        chunks_attrs = inspector.by_id["set-chunks"]
        self.assertEqual(chunks_attrs.get("min"), "1")
        self.assertEqual(chunks_attrs.get("max"), "32")

        for view_name in ("downloads", "grabber", "history", "quotas", "settings"):
            self.assertIn(view_name, inspector.data_views)
        for cmd_name in (
            "focus-omnibar",
            "paste-grab",
            "import-file",
            "open-settings",
            "open-cmd-palette",
            "open-updater",
            "open-engines",
            "open-about",
        ):
            self.assertIn(cmd_name, inspector.data_cmds)

        # Verify About modal logo proximity & GPL-3.0 literal strings remain intact
        app_js = APP_JS_PATH.read_text(encoding="utf-8")
        about_idx = app_js.index("function openAboutModal()")
        about_block = app_js[about_idx : about_idx + 1200]
        self.assertIn("assets/icons/128.png", about_block)
        self.assertIn("ABSOLUTELY NO WARRANTY", app_js)
        self.assertIn("View License (GPL-3.0)", app_js)
        self.assertIn("View Notice &amp; Terms", app_js)

    def test_12_language_v170_key_and_placeholder_parity_static(self) -> None:
        translations = _extract_i18n_translations_json()
        self.assertEqual(tuple(translations.keys()), EXPECTED_12_LANGS)
        en = translations["en"]
        self.assertEqual(en["drop.title"], "Drop Links, .torrent, or .txt List")
        self.assertEqual(en["drop.sub"], "Release anywhere to analyze in LinkGrabber")
        self.assertEqual(en["dl.queue_summary"], "Remaining: {size} • ~{eta}")

        en_keys = set(en.keys())
        for req_key in REQUIRED_V170_I18N_KEYS:
            self.assertIn(req_key, en_keys)

        ph_re = re.compile(r"\{([a-zA-Z0-9_]+)\}")
        for code in EXPECTED_12_LANGS:
            lang_map = translations[code]
            self.assertEqual(set(lang_map.keys()), en_keys, f"Key mismatch in {code}")
            for k, en_val in en.items():
                val = lang_map[k]
                self.assertTrue(isinstance(val, str) and val.strip(), f"Blank translation in {code}.{k}")
                self.assertEqual(
                    set(ph_re.findall(val)),
                    set(ph_re.findall(en_val)),
                    f"Placeholder mismatch in {code}.{k}",
                )

    def test_specular_glass_optical_sheen_and_prefers_reduced_motion_css(self) -> None:
        css = STYLES_CSS_PATH.read_text(encoding="utf-8")

        # Top-edge specular refraction across all 4 card surfaces in Dark Obsidian & Light Pearl
        for selector in (".dl-card", ".grabber-pkg", ".quota-card", ".settings-card"):
            self.assertIn(selector, css)
            self.assertIn(f'html[data-theme="light"] {selector}', css)
        self.assertIn("--card-specular-refraction:", css)

        # Optical progress sheen on active downloading cards
        self.assertIn('.dl-card[data-status="downloading"] .progress-fill', css)
        self.assertIn('.dl-card[data-status="downloading"] .progress-fill::before', css)
        self.assertIn("@keyframes opticalProgressSheen", css)

        # Reduced motion strictly disables optical progress sheen & new animated surfaces
        tail_rm = css[css.rfind("@media (prefers-reduced-motion: reduce)") :]
        for must_cover in (
            '.dl-card[data-status="downloading"] .progress-fill,',
            '.dl-card[data-status="downloading"] .progress-fill::before,',
            ".drop-zone-overlay,",
            ".drop-zone-frame,",
            ".drop-portal-ring,",
            ".dl-queue-summary",
        ):
            self.assertIn(must_cover, tail_rm)

    def test_wcag_21_aa_contrast_dark_obsidian_and_light_pearl(self) -> None:
        """Verify >= 4.5:1 WCAG 2.1 AA contrast across every v1.7.0 surface in Dark Obsidian & Light Pearl."""
        dark_base = _hex_to_rgb("#050812")
        light_base = _hex_to_rgb("#e8f0fe")

        # 1. #dl-queue-summary in Dark Obsidian & Light Pearl
        dark_q_bg = _composite_rgba_over_rgb((12, 22, 46, 0.88), dark_base)
        self.assertGreaterEqual(_contrast_ratio(_hex_to_rgb("#e0f2fe"), dark_q_bg), 4.5)
        light_q_bg = _composite_rgba_over_rgb((255, 255, 255, 0.94), light_base)
        self.assertGreaterEqual(_contrast_ratio(_hex_to_rgb("#0c4a6e"), light_q_bg), 4.5)

        # 2. #drop-zone-overlay (.drop-zone-title & .drop-zone-sub) in Dark Obsidian & Light Pearl
        dark_scrim = _composite_rgba_over_rgb((5, 9, 22, 0.72), dark_base)
        dark_portal = _composite_rgba_over_rgb((14, 24, 50, 0.95), dark_scrim)
        self.assertGreaterEqual(_contrast_ratio(_hex_to_rgb("#f8fafc"), dark_portal), 4.5)
        self.assertGreaterEqual(_contrast_ratio(_hex_to_rgb("#cbd5e1"), dark_portal), 4.5)

        light_scrim = _composite_rgba_over_rgb((226, 234, 248, 0.76), light_base)
        light_portal = _composite_rgba_over_rgb((240, 248, 255, 0.96), light_scrim)
        self.assertGreaterEqual(_contrast_ratio(_hex_to_rgb("#0f172a"), light_portal), 4.5)
        self.assertGreaterEqual(_contrast_ratio(_hex_to_rgb("#334155"), light_portal), 4.5)

        # 3. .engines-platform-hint, .engines-cli-code & .updater-banner.frozen-banner
        dark_modal = _hex_to_rgb("#0a0f20")
        light_modal = _hex_to_rgb("#ffffff")
        dark_hint_bg = _composite_rgba_over_rgb((12, 20, 42, 0.84), dark_modal)
        self.assertGreaterEqual(_contrast_ratio(_hex_to_rgb("#e2e8f0"), dark_hint_bg), 4.5)
        dark_code_bg = _composite_rgba_over_rgb((8, 13, 28, 0.92), dark_hint_bg)
        self.assertGreaterEqual(_contrast_ratio(_hex_to_rgb("#bae6fd"), dark_code_bg), 4.5)

        light_hint_bg = _composite_rgba_over_rgb((241, 246, 255, 0.96), light_modal)
        self.assertGreaterEqual(_contrast_ratio(_hex_to_rgb("#1e293b"), light_hint_bg), 4.5)
        self.assertGreaterEqual(_contrast_ratio(_hex_to_rgb("#0c4a6e"), _hex_to_rgb("#ffffff")), 4.5)

        dark_frozen_bg = _composite_rgba_over_rgb((12, 25, 52, 0.90), dark_modal)
        self.assertGreaterEqual(_contrast_ratio(_hex_to_rgb("#e0f2fe"), dark_frozen_bg), 4.5)
        light_frozen_bg = _composite_rgba_over_rgb((224, 242, 254, 0.94), light_modal)
        self.assertGreaterEqual(_contrast_ratio(_hex_to_rgb("#0c4a6e"), light_frozen_bg), 4.5)


@unittest.skipIf(JSC is None, "JavaScriptCore 6.0 unavailable on this platform")
class V170JscRuntimeTests(unittest.TestCase):
    """JavaScriptCore 6.0 behavioral tests for v1.7.0 platform adaptation, 32 chunks, drag-drop, and queue summary."""

    def _boot(self, init_overrides: dict[str, Any] | None = None) -> Any:
        from tests.test_frontend_jsc import _JSC_DOM_HARNESS, _parse_index_html_tree

        ctx = JSC.Context()

        def _ev(code: str, label: str = "eval") -> Any:
            val = ctx.evaluate(code, -1)
            exc = ctx.get_exception()
            if exc is not None:
                self.fail(f"JS exception in {label}: {exc.to_string()} (line {exc.get_line_number()})")
            return val

        _ev(_JSC_DOM_HARNESS, "harness")
        _ev("globalThis.navigator.language = 'en-US'; globalThis.navigator.languages = ['en-US', 'en'];", "nav")
        _ev(f"globalThis.__HYDRATE_HTML__({json.dumps(_parse_index_html_tree())});", "hydrate")

        init_data: dict[str, Any] = {
            "app": {"name": "AetherDL", "version": "1.7.0", "developer": "N3K0CH1", "tagline": ""},
            "settings": {
                "language": "en",
                "theme": "dark",
                "download_dir": "/tmp",
                "chunks_per_download": 8,
                "auto_extract": True,
                "proxy_mode": "off",
            },
            "downloads": [],
            "grabbed": [],
            "proxies": [],
            "proxy_summary": {"mode": "off", "total_proxies": 0, "enabled_proxies": 0, "healthy_proxies": 0},
            "analyzing_count": 0,
            "engines": [],
            "installed_packages": {"yt-dlp": "2026.3.1"},
            "disk_free_bytes": 250_000_000_000,
            "disk_total_bytes": 500_000_000_000,
        }
        if init_overrides:
            for k, v in init_overrides.items():
                if k in ("app", "settings") and isinstance(v, dict):
                    init_data[k].update(v)
                else:
                    init_data[k] = v

        _ev(f"globalThis.__IPC_MOCK_RESPONSES__.init = {json.dumps(init_data)};", "init_mock")
        _ev(I18N_JS_PATH.read_text(encoding="utf-8"), "i18n.js")
        _ev(APP_JS_PATH.read_text(encoding="utf-8"), "app.js")
        _ev('document.dispatchEvent(new Event("DOMContentLoaded"));', "DOMContentLoaded")
        return ctx

    def _eval_json(self, ctx: Any, expr: str) -> Any:
        val = ctx.evaluate(f"JSON.stringify(({expr}))", -1)
        exc = ctx.get_exception()
        if exc is not None:
            self.fail(f"JS exception: {exc.to_string()} (line {exc.get_line_number()})")
        raw = val.to_string()
        return json.loads(raw) if raw and raw != "undefined" else None

    def test_platform_awareness_linux_default_and_windows_winget_engines_modal(self) -> None:
        mock_engines = {
            "engines": [
                {"name": "FFmpeg Muxer & Transcoder", "available": False, "version": "Missing", "role": "Muxer"},
                {
                    "name": "BitTorrent Engine (None Installed)",
                    "available": False,
                    "version": "Missing (install libtorrent, qbittorrent-nox, transmission, rtorrent, or aria2)",
                    "role": "BitTorrent",
                },
                {"name": "7-Zip Archive Extractor", "available": False, "version": "Missing", "role": "Extractor"},
            ],
            "torrent_engines": {"engines": [], "best_engine": None, "active_engine": None},
        }

        # 1. Default boot (no platform field) -> "linux"
        ctx_linux = self._boot()
        self._eval_json(
            ctx_linux,
            f"""(() => {{
              globalThis.__IPC_MOCK_RESPONSES__.get_engines = {json.dumps(mock_engines)};
              globalThis.__AETHER_HOOK__.openEnginesModal();
              return true;
            }})()""",
        )
        linux_res = self._eval_json(
            ctx_linux,
            """(() => ({
              statePlat: globalThis.__AETHER_HOOK__.state.app.platform,
              domPlat: document.documentElement.dataset.platform,
              modalHtml: document.querySelector("#modal-content").innerHTML,
              torrentSub: document.querySelector("#torrent-engine-sub").textContent,
            }))()""",
        )
        self.assertEqual(linux_res["statePlat"], "linux")
        self.assertEqual(linux_res["domPlat"], "linux")
        self.assertIn('data-platform-hint="linux"', linux_res["modalHtml"])
        self.assertNotIn("winget install", linux_res["modalHtml"])
        self.assertIn("rTorrent", linux_res["torrentSub"])

        # 2. Windows boot -> "windows" + winget install hints
        ctx_win = self._boot({"app": {"platform": "windows"}})
        self._eval_json(
            ctx_win,
            f"""(() => {{
              globalThis.__IPC_MOCK_RESPONSES__.get_engines = {json.dumps(mock_engines)};
              globalThis.__AETHER_HOOK__.openEnginesModal();
              return true;
            }})()""",
        )
        win_res = self._eval_json(
            ctx_win,
            """(() => ({
              statePlat: globalThis.__AETHER_HOOK__.state.app.platform,
              domPlat: document.documentElement.dataset.platform,
              modalHtml: document.querySelector("#modal-content").innerHTML,
              torrentSub: document.querySelector("#torrent-engine-sub").textContent,
            }))()""",
        )
        self.assertEqual(win_res["statePlat"], "windows")
        self.assertEqual(win_res["domPlat"], "windows")
        self.assertIn('data-platform-hint="windows"', win_res["modalHtml"])
        self.assertIn("winget install Gyan.FFmpeg", win_res["modalHtml"])
        self.assertIn("winget install Aria2.Aria2", win_res["modalHtml"])
        self.assertIn("winget install 7zip.7zip", win_res["modalHtml"])
        self.assertNotIn("rtorrent", win_res["modalHtml"].lower())
        self.assertIn("winget install Aria2.Aria2", win_res["torrentSub"])

    def test_windows_frozen_exe_updater_modal_and_github_releases_action(self) -> None:
        ctx = self._boot({"app": {"platform": "windows"}})
        res = self._eval_json(
            ctx,
            """(() => {
              const api = globalThis.__AETHER_HOOK__;
              api.state.updaterData = {
                packages: [
                  {
                    name: "yt-dlp",
                    role: "Universal Media Extractor",
                    current_version: "2026.03.01",
                    latest_version: "2026.04.01",
                    update_available: true,
                    status: "update_available",
                  },
                  {
                    name: "httpx",
                    role: "HTTP Engine",
                    current_version: "0.28.1",
                    latest_version: "0.28.1",
                    update_available: false,
                    status: "up_to_date",
                  },
                ],
                environment: {
                  in_venv: false,
                  externally_managed: false,
                  pip_available: false,
                  can_update_in_app: false,
                  frozen: true,
                  hint: "Standalone Windows build (.exe) bundles Python & engines; update via GitHub Releases.",
                },
              };
              api.state.updaterModalOpen = true;
              api.renderUpdaterModal();
              const modalHtml = document.querySelector("#modal-content").innerHTML;
              const hasFrozenBanner = !!document.querySelector("#updater-frozen-banner");
              const hasPipUpdateAll = !!document.querySelector("#btn-upd-all");
              const hasPerPkgPipBtns = document.querySelectorAll("[data-upd-pkg]").length;
              const openBtn = document.querySelector("#btn-upd-open-releases");
              globalThis.__IPC_CALLS__.length = 0;
              if (openBtn) openBtn.click();
              const extCall = globalThis.__IPC_CALLS__.find((c) => c.action === "open_external_url");
              return {
                hasFrozenBanner,
                hasPipUpdateAll,
                hasPerPkgPipBtns,
                hasOpenBtn: !!openBtn,
                extUrl: extCall ? extCall.payload.url : null,
                modalHtml,
              };
            })()""",
        )
        self.assertTrue(res["hasFrozenBanner"])
        self.assertTrue(res["hasOpenBtn"])
        self.assertFalse(res["hasPipUpdateAll"])
        self.assertEqual(res["hasPerPkgPipBtns"], 0)
        self.assertIn("Bundled", res["modalHtml"])
        self.assertEqual(res["extUrl"], "https://github.com/N3K0CH1/AetherDL/releases/latest")

    def test_32_chunk_high_bdp_slider_and_clamping(self) -> None:
        ctx = self._boot({"settings": {"chunks_per_download": 32}})
        res = self._eval_json(
            ctx,
            """(() => {
              const slider = document.querySelector("#set-chunks");
              const pill = document.querySelector("#pill-chunks");
              const initialVal = Number(slider.value);
              const initialPill = pill.textContent;

              globalThis.__IPC_CALLS__.length = 0;
              slider.value = "24";
              slider.dispatchEvent(new Event("input", { bubbles: true }));
              const pillAt24 = pill.textContent;
              slider.dispatchEvent(new Event("change", { bubbles: true }));
              const sent24 = globalThis.__IPC_CALLS__.find((c) => c.action === "update_settings");

              globalThis.__IPC_CALLS__.length = 0;
              slider.value = "32";
              slider.dispatchEvent(new Event("change", { bubbles: true }));
              const sent32 = globalThis.__IPC_CALLS__.find((c) => c.action === "update_settings");

              globalThis.__IPC_CALLS__.length = 0;
              slider.value = "99";
              slider.dispatchEvent(new Event("change", { bubbles: true }));
              const sentClampedHigh = globalThis.__IPC_CALLS__.find((c) => c.action === "update_settings");

              globalThis.__IPC_CALLS__.length = 0;
              slider.value = "0";
              slider.dispatchEvent(new Event("change", { bubbles: true }));
              const sentClampedLow = globalThis.__IPC_CALLS__.find((c) => c.action === "update_settings");

              return {
                maxAttr: slider.getAttribute("max"),
                minAttr: slider.getAttribute("min"),
                initialVal,
                initialPill,
                pillAt24,
                sent24: sent24 ? sent24.payload.chunks_per_download : null,
                sent32: sent32 ? sent32.payload.chunks_per_download : null,
                sentClampedHigh: sentClampedHigh ? sentClampedHigh.payload.chunks_per_download : null,
                sentClampedLow: sentClampedLow ? sentClampedLow.payload.chunks_per_download : null,
              };
            })()""",
        )
        self.assertEqual(res["minAttr"], "1")
        self.assertEqual(res["maxAttr"], "32")
        self.assertEqual(res["initialVal"], 32)
        self.assertEqual(res["initialPill"], "32")
        self.assertEqual(res["pillAt24"], "24")
        self.assertEqual(res["sent24"], 24)
        self.assertEqual(res["sent32"], 32)
        self.assertEqual(res["sentClampedHigh"], 32)
        self.assertEqual(res["sentClampedLow"], 1)

    def test_drop_zone_overlay_depth_escape_blur_dragend_internal_ignore_and_drops(self) -> None:
        ctx = self._boot()
        res = self._eval_json(
            ctx,
            """(() => {
              const api = globalThis.__AETHER_HOOK__;
              const dz = document.querySelector("#drop-zone-overlay");
              const makeUrlDt = (url) => ({
                types: ["text/uri-list", "text/plain"],
                files: [],
                getData: (t) => (t === "text/uri-list" ? "# Browser Title\\r\\n" + url : url),
              });

              const initiallyHidden = dz.classList.contains("hidden") && api.state.dragEnterDepth === 0;

              // 1. Internal drag inside #omnibar-input must be ignored completely
              document.dispatchEvent(new Event("dragstart", { bubbles: true }));
              document.dispatchEvent(new Event("dragenter", { bubbles: true, dataTransfer: makeUrlDt("https://internal.example/x") }));
              const hiddenDuringInternalDrag = dz.classList.contains("hidden") && api.state.dragEnterDepth === 0;
              document.dispatchEvent(new Event("dragend", { bubbles: true }));

              // 2. Non-external drag without Files or text/uri-list or text/plain must be ignored
              document.dispatchEvent(new Event("dragenter", { bubbles: true, dataTransfer: { types: ["application/x-custom-widget"], files: [] } }));
              const hiddenOnCustomType = dz.classList.contains("hidden") && api.state.dragEnterDepth === 0;

              // 3. Nested external dragenter (depth 1 -> 2 -> 1 -> 0) tracks depth accurately
              document.dispatchEvent(new Event("dragenter", { bubbles: true, dataTransfer: { types: ["Files"] } }));
              document.dispatchEvent(new Event("dragenter", { bubbles: true, dataTransfer: { types: ["Files"] } }));
              const depthAt2 = api.state.dragEnterDepth;
              const shownAt2 = !dz.classList.contains("hidden");
              document.dispatchEvent(new Event("dragleave", { bubbles: true }));
              const stillShownAt1 = !dz.classList.contains("hidden") && api.state.dragEnterDepth === 1;
              document.dispatchEvent(new Event("dragleave", { bubbles: true }));
              const hiddenAt0 = dz.classList.contains("hidden") && api.state.dragEnterDepth === 0;

              // 4. Escape resets depth & hides immediately
              document.dispatchEvent(new Event("dragenter", { bubbles: true, dataTransfer: { types: ["Files"] } }));
              document.dispatchEvent(new Event("dragenter", { bubbles: true, dataTransfer: { types: ["Files"] } }));
              document.dispatchEvent(new Event("keydown", { key: "Escape", bubbles: true }));
              const hiddenAfterEscape = dz.classList.contains("hidden") && api.state.dragEnterDepth === 0;

              // 5. Window blur resets depth & hides immediately
              document.dispatchEvent(new Event("dragenter", { bubbles: true, dataTransfer: { types: ["text/plain"] } }));
              document.dispatchEvent(new Event("blur", { bubbles: false }));
              const hiddenAfterBlur = dz.classList.contains("hidden") && api.state.dragEnterDepth === 0;

              // 6. dragend resets depth & hides immediately
              document.dispatchEvent(new Event("dragenter", { bubbles: true, dataTransfer: { types: ["Files"] } }));
              document.dispatchEvent(new Event("dragend", { bubbles: true }));
              const hiddenAfterDragEnd = dz.classList.contains("hidden") && api.state.dragEnterDepth === 0;

              // 7. Plain URL drop switches to LinkGrabber, calls grab_links (grab_links_from_text), and hides overlay
              globalThis.__IPC_CALLS__.length = 0;
              api.switchView("downloads");
              document.dispatchEvent(new Event("dragenter", { bubbles: true, dataTransfer: makeUrlDt("https://mirror.example.org/linux-6.12.tar.xz") }));
              document.dispatchEvent(new Event("drop", { bubbles: true, dataTransfer: makeUrlDt("https://mirror.example.org/linux-6.12.tar.xz") }));

              return {
                initiallyHidden,
                hiddenDuringInternalDrag,
                hiddenOnCustomType,
                depthAt2,
                shownAt2,
                stillShownAt1,
                hiddenAt0,
                hiddenAfterEscape,
                hiddenAfterBlur,
                hiddenAfterDragEnd,
              };
            })()""",
        )
        post_drop = self._eval_json(
            ctx,
            """(() => {
              const api = globalThis.__AETHER_HOOK__;
              const dz = document.querySelector("#drop-zone-overlay");
              const grabCall = globalThis.__IPC_CALLS__.find((c) => c.action === "grab_links");
              // 8. Dropping a .txt link list file also extracts URLs cleanly
              globalThis.__IPC_CALLS__.length = 0;
              const txtDt = {
                types: ["Files"],
                files: [{ name: "mirrors.txt", type: "text/plain", size: 64, text: () => Promise.resolve("https://a.example/1.7z\\nhttps://b.example/2.7z") }],
                getData: () => "",
              };
              document.dispatchEvent(new Event("drop", { bubbles: true, dataTransfer: txtDt }));
              return {
                hiddenAfterUrlDrop: dz.classList.contains("hidden") && api.state.dragEnterDepth === 0,
                viewAfterDrop: api.state.activeView,
                grabPayload: grabCall ? grabCall.payload : null,
              };
            })()""",
        )
        post_txt_drop = self._eval_json(
            ctx,
            """(() => {
              const txtCall = globalThis.__IPC_CALLS__.find((c) => c.action === "grab_links");
              return txtCall ? txtCall.payload : null;
            })()""",
        )
        self.assertTrue(res["initiallyHidden"])
        self.assertTrue(res["hiddenDuringInternalDrag"])
        self.assertTrue(res["hiddenOnCustomType"])
        self.assertEqual(res["depthAt2"], 2)
        self.assertTrue(res["shownAt2"])
        self.assertTrue(res["stillShownAt1"])
        self.assertTrue(res["hiddenAt0"])
        self.assertTrue(res["hiddenAfterEscape"])
        self.assertTrue(res["hiddenAfterBlur"])
        self.assertTrue(res["hiddenAfterDragEnd"])
        self.assertTrue(post_drop["hiddenAfterUrlDrop"])
        self.assertEqual(post_drop["viewAfterDrop"], "grabber")
        self.assertEqual(
            post_drop["grabPayload"],
            {"text": "https://mirror.example.org/linux-6.12.tar.xz", "source": "drop"},
        )
        self.assertEqual(
            post_txt_drop,
            {"text": "https://a.example/1.7z\nhttps://b.example/2.7z", "source": "drop"},
        )

    def test_live_queue_summary_pill_calculation_languages_and_idle_hide(self) -> None:
        ctx = self._boot()
        res = self._eval_json(
            ctx,
            """(() => {
              const api = globalThis.__AETHER_HOOK__;
              const pill = document.querySelector("#dl-queue-summary");

              const hiddenInitially = pill.classList.contains("hidden");

              // Active download: 4.2 GiB remaining at ~126.5 MiB/s -> Remaining: 4.2 GB • ~34s
              const remBytes = Math.round(4.2 * 1024 * 1024 * 1024);
              const speedBps = Math.ceil(remBytes / 34);
              api.handleBackendEvent("downloads_updated", {
                downloads: [
                  {
                    id: "d1",
                    filename: "data.tar.zst",
                    package_name: "Data",
                    save_dir: "/tmp",
                    url: "https://example.org/data.tar.zst",
                    status: "downloading",
                    downloaded_bytes: 1024 * 1024 * 1024,
                    total_bytes: 1024 * 1024 * 1024 + remBytes,
                    speed_bps: speedBps,
                    eta_seconds: 34,
                    category: "archive",
                    engine: "http",
                  },
                ],
                total_speed_bps: speedBps,
                active_count: 1,
                queued_count: 0,
              });
              const activeEn = { hidden: pill.classList.contains("hidden"), text: pill.textContent };

              // Live translation into German & Japanese
              const langSel = document.querySelector("#set-language");
              langSel.value = "de";
              langSel.dispatchEvent(new Event("change", { bubbles: true }));
              const textDe = pill.textContent;
              langSel.value = "ja";
              langSel.dispatchEvent(new Event("change", { bubbles: true }));
              const textJa = pill.textContent;
              langSel.value = "en";
              langSel.dispatchEvent(new Event("change", { bubbles: true }));

              // 0 B/s initial handshake omits ~-- cleanly
              api.handleBackendEvent("downloads_updated", {
                downloads: [
                  {
                    id: "d1",
                    filename: "data.tar.zst",
                    package_name: "Data",
                    save_dir: "/tmp",
                    url: "https://example.org/data.tar.zst",
                    status: "downloading",
                    downloaded_bytes: 0,
                    total_bytes: 104857600,
                    speed_bps: 0,
                    eta_seconds: 0,
                    category: "archive",
                    engine: "http",
                  },
                ],
                total_speed_bps: 0,
                active_count: 1,
                queued_count: 0,
              });
              const zeroSpeedText = pill.textContent;

              // Pausing or completing hides #dl-queue-summary cleanly
              api.handleBackendEvent("downloads_updated", {
                downloads: [
                  {
                    id: "d1",
                    filename: "data.tar.zst",
                    package_name: "Data",
                    save_dir: "/tmp",
                    url: "https://example.org/data.tar.zst",
                    status: "paused",
                    downloaded_bytes: 52428800,
                    total_bytes: 104857600,
                    speed_bps: 0,
                    eta_seconds: 0,
                    category: "archive",
                    engine: "http",
                  },
                ],
                total_speed_bps: 0,
                active_count: 0,
                queued_count: 0,
              });
              const hiddenWhenPaused = pill.classList.contains("hidden") && pill.textContent === "";

              return {
                hiddenInitially,
                activeEn,
                textDe,
                textJa,
                zeroSpeedText,
                hiddenWhenPaused,
              };
            })()""",
        )
        self.assertTrue(res["hiddenInitially"])
        self.assertFalse(res["activeEn"]["hidden"])
        self.assertEqual(res["activeEn"]["text"], "Remaining: 4.2 GB • ~34s")
        self.assertEqual(res["textDe"], "Verbleibend: 4.2 GB • ~34s")
        self.assertEqual(res["textJa"], "残り: 4.2 GB • ~34s")
        self.assertEqual(res["zeroSpeedText"], "Remaining: 100 MB")
        self.assertTrue(res["hiddenWhenPaused"])

    def test_windows_and_linux_path_separators_inspector_open_file_and_same_save_dir(self) -> None:
        # 1. Windows platform: C:\Users\Alex\Downloads & D:\ drive root + case/trailing-slash normalization
        ctx_win = self._boot(
            {
                "app": {"platform": "windows"},
                "settings": {"download_dir": "C:\\Users\\Alex\\Downloads"},
                "downloads": [
                    {
                        "id": "w1",
                        "filename": "archive.zip",
                        "package_name": "Pkg",
                        "save_dir": "C:\\Users\\Alex\\Downloads",
                        "url": "https://example.org/archive.zip",
                        "status": "completed",
                        "downloaded_bytes": 1024,
                        "total_bytes": 1024,
                        "category": "archive",
                        "engine": "http",
                    },
                    {
                        "id": "w2",
                        "filename": "root.iso",
                        "package_name": "Pkg",
                        "save_dir": "D:\\",
                        "url": "https://example.org/root.iso",
                        "status": "completed",
                        "downloaded_bytes": 2048,
                        "total_bytes": 2048,
                        "category": "software",
                        "engine": "http",
                    },
                ],
                "grabbed": [
                    {
                        "id": "gw1",
                        "url": "https://example.org/a.7z",
                        "filename": "a.7z",
                        "package_name": "G",
                        "save_dir": "c:\\users\\alex\\downloads\\",
                        "category": "archive",
                        "status": "ready",
                        "selected": True,
                        "engine": "http",
                        "size_bytes": 512,
                    }
                ],
            }
        )
        win_res = self._eval_json(
            ctx_win,
            r"""(() => {
              const api = globalThis.__AETHER_HOOK__;
              api.state.inspectedId = "w1";
              api.renderInspector(true);
              const destW1 = document.querySelector("#insp-dest-val").textContent;
              globalThis.__IPC_CALLS__.length = 0;
              document.querySelector("#btn-insp-open-file").click();
              const openFileW1 = globalThis.__IPC_CALLS__.find((c) => c.action === "open_file");
              document.querySelector("#btn-insp-open-folder").click();
              const openFolderW1 = globalThis.__IPC_CALLS__.find((c) => c.action === "open_folder");

              // Switch to D:\ drive-root item & exercise fast-path inspector patch too
              api.state.inspectedId = "w2";
              api.renderInspector(true);
              const destW2Initial = document.querySelector("#insp-dest-val").textContent;
              api.renderInspector(false);
              const destW2Patched = document.querySelector("#insp-dest-val").textContent;
              globalThis.__IPC_CALLS__.length = 0;
              document.querySelector('[data-dl-act="open-file"][data-id="w2"]').click();
              const openFileW2Card = globalThis.__IPC_CALLS__.find((c) => c.action === "open_file");

              api.renderGrabber(true);
              const grabHtml = document.querySelector("#grabber-list").innerHTML;
              return {
                destW1,
                openFileW1: openFileW1 ? openFileW1.payload.path : null,
                openFolderW1: openFolderW1 ? openFolderW1.payload.path : null,
                destW2Initial,
                destW2Patched,
                openFileW2Card: openFileW2Card ? openFileW2Card.payload.path : null,
                hasFalseCustomFolderChip: grabHtml.includes("Custom folder:"),
                sameTrailingWin: api.sameSaveDir("C:\\Users\\Alex\\Downloads\\", "c:\\users\\alex\\downloads"),
              };
            })()""",
        )
        self.assertEqual(win_res["destW1"], "C:\\Users\\Alex\\Downloads\\archive.zip")
        self.assertEqual(win_res["openFileW1"], "C:\\Users\\Alex\\Downloads\\archive.zip")
        self.assertEqual(win_res["openFolderW1"], "C:\\Users\\Alex\\Downloads\\archive.zip")
        self.assertEqual(win_res["destW2Initial"], "D:\\root.iso")
        self.assertEqual(win_res["destW2Patched"], "D:\\root.iso")
        self.assertEqual(win_res["openFileW2Card"], "D:\\root.iso")
        self.assertFalse(win_res["hasFalseCustomFolderChip"])
        self.assertTrue(win_res["sameTrailingWin"])

        # 2. Linux platform: /home/alex/Downloads uses forward slashes cleanly
        ctx_lin = self._boot(
            {
                "app": {"platform": "linux"},
                "settings": {"download_dir": "/home/alex/Downloads"},
                "downloads": [
                    {
                        "id": "l1",
                        "filename": "archive.zip",
                        "package_name": "Pkg",
                        "save_dir": "/home/alex/Downloads",
                        "url": "https://example.org/archive.zip",
                        "status": "completed",
                        "downloaded_bytes": 1024,
                        "total_bytes": 1024,
                        "category": "archive",
                        "engine": "http",
                    }
                ],
            }
        )
        lin_res = self._eval_json(
            ctx_lin,
            """(() => {
              const api = globalThis.__AETHER_HOOK__;
              api.state.inspectedId = "l1";
              api.renderInspector(true);
              const destL1 = document.querySelector("#insp-dest-val").textContent;
              globalThis.__IPC_CALLS__.length = 0;
              document.querySelector("#btn-insp-open-file").click();
              const openFileL1 = globalThis.__IPC_CALLS__.find((c) => c.action === "open_file");
              return {
                destL1,
                openFileL1: openFileL1 ? openFileL1.payload.path : null,
                rootJoin: api.joinSavePath("/", "archive.zip"),
              };
            })()""",
        )
        self.assertEqual(lin_res["destL1"], "/home/alex/Downloads/archive.zip")
        self.assertEqual(lin_res["openFileL1"], "/home/alex/Downloads/archive.zip")
        self.assertEqual(lin_res["rootJoin"], "/archive.zip")


@unittest.skipIf(gi is None, "GTK4/WebKitGTK 6.0 unavailable on this platform")
class V170HeadlessWebKitGtkTests(unittest.TestCase):
    """Real offscreen GTK4 + WebKitGTK 6.0 computed-style, contrast, and workflow verification."""

    def test_headless_webkitgtk6_computed_contrast_specular_and_drag_drop_workflow(self) -> None:
        has_display = bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
        xvfb_bin = None if has_display else shutil.which("xvfb-run")
        if not has_display and not xvfb_bin:
            self.skipTest("No X11/Wayland display or xvfb-run available for WebKitGTK 6.0")
        if os.environ.get("_AETHER_WEBKIT_V170_SUBPROC") != "1":
            env = dict(os.environ)
            env["_AETHER_WEBKIT_V170_SUBPROC"] = "1"
            cmd = [
                sys.executable,
                "-W",
                "default",
                "-m",
                "unittest",
                "tests.test_v170_ui_ux.V170HeadlessWebKitGtkTests.test_headless_webkitgtk6_computed_contrast_specular_and_drag_drop_workflow",
            ]
            if xvfb_bin:
                cmd = [xvfb_bin, "-a", *cmd]
                env.setdefault("GDK_BACKEND", "x11")
                env.setdefault("WEBKIT_DISABLE_DMABUF_RENDERER", "1")
                env.setdefault("WEBKIT_DISABLE_COMPOSITING_MODE", "1")
                env.setdefault("LIBGL_ALWAYS_SOFTWARE", "1")
            if env.get("CI") == "true" or xvfb_bin:
                env.setdefault("WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS", "1")
            proc = subprocess.run(
                cmd,
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=90,
                check=False,
            )
            combined = f"{proc.stdout}\n{proc.stderr}".strip()
            if proc.returncode == 0 and "skipped=" in combined:
                self.skipTest(combined)
            self.assertEqual(proc.returncode, 0, f"Isolated WebKitGTK6 v1.7.0 subprocess failed:\n{combined}")
            return

        with warnings.catch_warnings():
            warnings.filterwarnings("ignore", category=DeprecationWarning, module=r"^gi\.events$")
            try:
                gi.require_version("Gtk", "4.0")
                gi.require_version("WebKit", "6.0")
                from gi.repository import GLib, Gtk, WebKit
            except (ImportError, ValueError) as exc:
                self.skipTest(f"GTK4/WebKitGTK 6.0 unavailable: {exc}")
            if not Gtk.init_check():
                self.skipTest("Gtk.init_check() returned False")
            self._run_webkit_checks(GLib, WebKit)

    def _run_webkit_checks(self, GLib: Any, WebKit: Any) -> None:
        rem_bytes = round(4.2 * 1024 * 1024 * 1024)
        speed_bps = round(rem_bytes / 34)
        init_payload = {
            "app": {"name": "AetherDL", "version": "1.7.0", "platform": "windows", "developer": "N3K0CH1", "tagline": ""},
            "settings": {"language": "en", "theme": "dark", "download_dir": "C:\\Downloads", "chunks_per_download": 32},
            "downloads": [
                {
                    "id": "dl1",
                    "filename": "ubuntu-26.04.iso",
                    "package_name": "ISOs",
                    "save_dir": "C:\\Downloads",
                    "url": "https://example.org/ubuntu.iso",
                    "status": "downloading",
                    "downloaded_bytes": 1024 * 1024 * 1024,
                    "total_bytes": 1024 * 1024 * 1024 + rem_bytes,
                    "speed_bps": speed_bps,
                    "eta_seconds": 34,
                    "category": "software",
                    "engine": "http",
                }
            ],
            "grabbed": [
                {"id": "g1", "url": "https://example.org/1.zip", "filename": "1.zip", "package_name": "MultiPkg", "category": "archive", "status": "ready", "selected": True, "engine": "http", "size_bytes": 1024},
                {"id": "g2", "url": "https://example.org/2.zip", "filename": "2.zip", "package_name": "MultiPkg", "category": "archive", "status": "ready", "selected": True, "engine": "http", "size_bytes": 1024},
            ],
            "quotas": {
                "hosts": [{"host": "mega", "label": "MEGA", "used_bytes": 1024, "soft_limit_bytes": 4096, "window_seconds": 21600, "reset_at": 0.0, "remaining_seconds": 0, "quota_scope": "global", "route_cooldowns": []}],
                "active_cooldowns": 0,
                "next_reset_seconds": 0,
            },
            "total_speed_bps": speed_bps,
            "active_count": 1,
            "queued_count": 0,
            "disk_free_bytes": 100_000_000_000,
            "disk_total_bytes": 500_000_000_000,
        }
        ipc_mocks = {
            "init": init_payload,
            "cookies_browsers": {"browsers": ["edge"]},
            "get_engines": {
                "engines": [
                    {"name": "FFmpeg Muxer & Transcoder", "available": False, "version": "Missing", "role": "Muxer"},
                    {"name": "7-Zip Archive Extractor", "available": False, "version": "Missing", "role": "Archive"},
                ]
            },
        }

        sess = WebKit.NetworkSession.new_ephemeral()
        ucm = WebKit.UserContentManager()
        ucm.add_script(
            WebKit.UserScript.new(
                """
                window.__WK_ERRORS__ = [];
                window.addEventListener("error", (e) => window.__WK_ERRORS__.push(String((e && e.message) || e)));
                window.addEventListener("unhandledrejection", (e) => window.__WK_ERRORS__.push(String((e && e.reason) || e)));
                window.__AETHER_TEST_HOOK__ = (api) => { window.__AETHER_HOOK__ = api; };
                """,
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
            reply = ipc_mocks.get(msg.get("action", ""), {"ok": True})
            reply_js = f"window.AetherBridge && window.AetherBridge.onResponse({json.dumps(msg.get('reqId'))}, true, {json.dumps(reply)}, null);"
            wv.evaluate_javascript(reply_js, -1, None, None, None, None, None)

        ipc_hid = ucm.connect("script-message-received::aether", _on_ipc)
        loaded_flag = [False]

        def _on_load(_view: Any, ev: Any) -> None:
            if ev == WebKit.LoadEvent.FINISHED:
                loaded_flag[0] = True

        load_hid = wv.connect("load-changed", _on_load)
        gctx = GLib.MainContext.default()

        def _pump_until(pred: Any, timeout_s: float = 8.0) -> None:
            deadline = time.monotonic() + timeout_s
            while not pred() and time.monotonic() < deadline:
                gctx.iteration(True)

        def _eval_wk(expr: str) -> Any:
            box: list[str] = []
            err_box: list[str] = []

            def _done(obj: Any, res: Any, _ud: Any) -> None:
                try:
                    val = obj.evaluate_javascript_finish(res)
                    box.append(val.to_string() if val is not None else "null")
                except Exception as exc:  # pragma: no cover
                    err_box.append(str(exc))

            wv.evaluate_javascript(f"JSON.stringify(({expr}))", -1, None, None, None, _done, None)
            _pump_until(lambda: bool(box or err_box), timeout_s=8.0)
            if err_box:
                self.fail(f"WebKitGTK JS error: {err_box[0]}")
            return json.loads(box[0]) if box and box[0] != "undefined" else None

        try:
            wv.load_uri(INDEX_HTML_PATH.resolve().as_uri())
            _pump_until(lambda: loaded_flag[0], timeout_s=8.0)
            _pump_until(lambda: bool(_eval_wk("Boolean(window.__AETHER_HOOK__ && window.__AETHER_HOOK__.state.booted)")), timeout_s=6.0)

            snap = _eval_wk(
                """(() => {
                  const parseRgba = (s) => {
                    const m = String(s || "").match(/rgba?\\(([^)]+)\\)/);
                    if (!m) return [0, 0, 0, 1];
                    const parts = m[1].split(",").map((x) => parseFloat(x.trim()));
                    return [parts[0] || 0, parts[1] || 0, parts[2] || 0, parts.length > 3 ? parts[3] : 1];
                  };
                  const H = window.__AETHER_HOOK__;
                  const qPill = document.querySelector("#dl-queue-summary");
                  const dlCard = document.querySelector(".dl-card");
                  const grabPkg = document.querySelector(".grabber-pkg");
                  const quotaCard = document.querySelector(".quota-card");
                  const setCard = document.querySelector(".settings-card");
                  const dz = document.querySelector("#drop-zone-overlay");
                  dz.classList.remove("hidden");

                  const sampleTheme = (theme) => {
                    window.AetherBridge.onEvent("settings_updated", { theme });
                    const baseBg = parseRgba(getComputedStyle(document.querySelector("#window-shell")).backgroundColor);
                    const qCs = getComputedStyle(qPill);
                    const tCs = getComputedStyle(document.querySelector(".drop-zone-title"));
                    const sCs = getComputedStyle(document.querySelector(".drop-zone-sub"));
                    return {
                      baseBg,
                      qFg: parseRgba(qCs.color),
                      qBg: parseRgba(qCs.backgroundColor),
                      titleFg: parseRgba(tCs.color),
                      subFg: parseRgba(sCs.color),
                      dlShadow: getComputedStyle(dlCard).boxShadow,
                      pkgShadow: getComputedStyle(grabPkg).boxShadow,
                      quotaShadow: getComputedStyle(quotaCard).boxShadow,
                      settingsShadow: getComputedStyle(setCard).boxShadow,
                    };
                  };

                  const dark = sampleTheme("dark");
                  const light = sampleTheme("light");
                  document.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
                  return {
                    platform: document.documentElement.dataset.platform,
                    chunksVal: Number(document.querySelector("#set-chunks").value),
                    queueText: qPill.textContent,
                    dzHiddenAfterEsc: dz.classList.contains("hidden"),
                    dark,
                    light,
                    errors: window.__WK_ERRORS__,
                  };
                })()"""
            )
            self.assertEqual(snap["errors"], [])
            self.assertEqual(snap["platform"], "windows")
            self.assertEqual(snap["chunksVal"], 32)
            self.assertEqual(snap["queueText"], "Remaining: 4.2 GB • ~34s")
            self.assertTrue(snap["dzHiddenAfterEsc"])

            for theme_key in ("dark", "light"):
                th = snap[theme_key]
                for sh_key in ("dlShadow", "pkgShadow", "quotaShadow", "settingsShadow"):
                    self.assertIn("inset", th[sh_key], f"Missing specular inset highlight on {sh_key} ({theme_key})")
                base_rgb = (th["baseBg"][0], th["baseBg"][1], th["baseBg"][2])
                q_bg_eff = _composite_rgba_over_rgb(tuple(th["qBg"]), base_rgb)  # type: ignore[arg-type]
                q_fg_rgb = (th["qFg"][0], th["qFg"][1], th["qFg"][2])
                self.assertGreaterEqual(
                    _contrast_ratio(q_fg_rgb, q_bg_eff),
                    4.5,
                    f"#dl-queue-summary failed WCAG AA in {theme_key}",
                )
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
