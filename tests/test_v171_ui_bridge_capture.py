# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""v1.7.1 regression & adversarial test suite for UI/UX, Edge WebView2 + WebKitGTK parity, Bridge & Capture."""

from __future__ import annotations

import base64
import hashlib
import http.server
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import aether_dl.bridge as bridge_mod
import aether_dl.link_analyzer as la_mod
import aether_dl.web_capture as wc_mod
from aether_dl.bridge import (
    MAX_TEXT_IMPORT_BYTES,
    MAX_TORRENT_IMPORT_BYTES,
    Bridge,
    _decode_bounded_torrent_b64,
)
from aether_dl.models import AppSettings, DownloadItem, GrabbedItem
from tests.helpers import local_http_server, managed_download_manager

try:
    import gi

    gi.require_version("Gtk", "4.0")
    gi.require_version("WebKit", "6.0")
    gi.require_version("JavaScriptCore", "6.0")
    from gi.repository import GLib, Gtk, JavaScriptCore as JSC, WebKit
except Exception:  # pragma: no cover - Windows or headless non-GI environments
    gi = None  # type: ignore[assignment]
    GLib = None  # type: ignore[assignment]
    Gtk = None  # type: ignore[assignment]
    WebKit = None  # type: ignore[assignment]
    JSC = None  # type: ignore[assignment]


REPO_ROOT = Path(__file__).resolve().parents[1]
UI_DIR = REPO_ROOT / "aether_dl" / "ui"
INDEX_HTML_PATH = UI_DIR / "index.html"
STYLES_CSS_PATH = UI_DIR / "styles.css"
APP_JS_PATH = UI_DIR / "app.js"
I18N_JS_PATH = UI_DIR / "i18n.js"

ALL_12_LANGS = ("en", "de", "es", "fr", "pt", "it", "ru", "pl", "tr", "ja", "zh", "ko")


class _StubWindow:
    """Thread-safe stub window works on both Linux and simulated win32 without GTK."""

    def __init__(self) -> None:
        self._ui_initialized = True
        self._view_lock = threading.Lock()
        self._pending_view = ""
        self._pending_toasts: list[dict[str, Any]] = []
        self._is_maximized = False
        self._is_fullscreen = False
        self._is_tiled = False
        self.evaluated_js: list[str] = []
        self.replies: list[tuple[str | None, bool, Any, str | None]] = []

    def run_on_main_thread(self, fn: Any) -> None:
        fn()

    def send_notification(self, *_args: object, **_kwargs: object) -> None:
        pass

    def set_clipboard_monitor(self, _enabled: bool) -> None:
        pass

    def eval_js(self, script: str) -> bool:
        self.evaluated_js.append(script)
        prefix = "window.AetherBridge && window.AetherBridge.onResponse("
        if script.startswith(prefix) and script.endswith(");"):
            inner = "[" + script[len(prefix) : -2] + "]"
            req_id, ok, data, error = json.loads(inner)
            self.replies.append((req_id, bool(ok), data, error))
        return False


def _load_i18n_translations() -> dict[str, dict[str, str]]:
    src = I18N_JS_PATH.read_text(encoding="utf-8")
    start_marker = "  const TRANSLATIONS = "
    end_marker = ";\n\n  let currentSetting = "
    start_idx = src.index(start_marker) + len(start_marker)
    end_idx = src.index(end_marker, start_idx)
    return json.loads(src[start_idx:end_idx])


class V171CssAndLocalizationStaticTests(unittest.TestCase):
    """Static verification of WebView2 + WebKitGTK CSS parity, slider geometry, backdrop-filter, and 12-lang keys."""

    def test_windows11_and_linux_typography_stack(self) -> None:
        css = STYLES_CSS_PATH.read_text(encoding="utf-8")
        m_sans = re.search(r"--font-sans\s*:\s*([^;]+);", css)
        self.assertIsNotNone(m_sans)
        sans_val = m_sans.group(1)  # type: ignore[union-attr]
        for expected in (
            '"Inter"',
            '"Segoe UI Variable Text"',
            '"Segoe UI Variable"',
            '"Segoe UI"',
            '"Cantarell"',
            '"Noto Sans"',
            "system-ui",
            "sans-serif",
        ):
            self.assertIn(expected, sans_val)
        # Native Windows 11 variable fonts must precede generic system-ui fallback
        self.assertLess(sans_val.index('"Segoe UI Variable Text"'), sans_val.index("system-ui"))
        self.assertLess(sans_val.index('"Inter"'), sans_val.index("system-ui"))

        m_mono = re.search(r"--font-mono\s*:\s*([^;]+);", css)
        self.assertIsNotNone(m_mono)
        mono_val = m_mono.group(1)  # type: ignore[union-attr]
        for expected_mono in ('"JetBrains Mono"', '"Cascadia Mono"', '"Consolas"', "monospace"):
            self.assertIn(expected_mono, mono_val)

    def test_glass_range_slider_track_and_thumb_vertical_centering_for_chromium_webview2(self) -> None:
        css = STYLES_CSS_PATH.read_text(encoding="utf-8")
        m_track = re.search(r"\.glass-range::-webkit-slider-runnable-track\s*\{([^}]+)\}", css)
        self.assertIsNotNone(m_track, "Missing .glass-range::-webkit-slider-runnable-track rule for Chromium/WebView2")
        track_body = m_track.group(1)  # type: ignore[union-attr]
        m_track_h = re.search(r"height\s*:\s*(\d+)px\s*;", track_body)
        self.assertIsNotNone(m_track_h)
        track_h = int(m_track_h.group(1))  # type: ignore[union-attr]

        m_thumb = re.search(r"\.glass-range::-webkit-slider-thumb\s*\{([^}]+)\}", css)
        self.assertIsNotNone(m_thumb)
        thumb_body = m_thumb.group(1)  # type: ignore[union-attr]
        m_thumb_h = re.search(r"height\s*:\s*(\d+)px\s*;", thumb_body)
        m_margin_top = re.search(r"margin-top\s*:\s*(-?\d+)px\s*;", thumb_body)
        self.assertIsNotNone(m_thumb_h)
        self.assertIsNotNone(m_margin_top, "Chromium/WebView2 requires negative margin-top to center slider thumb")
        thumb_h = int(m_thumb_h.group(1))  # type: ignore[union-attr]
        margin_top = int(m_margin_top.group(1))  # type: ignore[union-attr]
        self.assertEqual(margin_top, (track_h - thumb_h) // 2)

        # Ensure track has no CSS border shrinking content-box height differently between Blink and WebKit
        self.assertNotRegex(track_body, r"(?<![-\w])border\s*:\s*[1-9]")
        self.assertIn(".glass-range::-moz-range-track", css)
        self.assertIn(".glass-range::-moz-range-thumb", css)

    def test_every_backdrop_filter_rule_has_matching_webkit_backdrop_filter(self) -> None:
        css = re.sub(r"/\*.*?\*/", "", STYLES_CSS_PATH.read_text(encoding="utf-8"), flags=re.DOTALL)
        checked_blocks = 0
        for block_match in re.finditer(r"([^{}]+)\{([^{}]+)\}", css):
            sel = block_match.group(1).strip()
            body = block_match.group(2)
            std = re.findall(r"(?<![-\w])backdrop-filter\s*:\s*([^;]+);", body)
            if not std:
                continue
            checked_blocks += 1
            wk = re.findall(r"-webkit-backdrop-filter\s*:\s*([^;]+);", body)
            self.assertTrue(wk, f"Rule '{sel}' declares backdrop-filter without -webkit-backdrop-filter")
            self.assertEqual(std[-1].strip(), wk[-1].strip(), f"Mismatched backdrop-filter values in '{sel}'")
        self.assertGreaterEqual(checked_blocks, 8)

    def test_maximized_border_radius_close_hit_target_and_overlay_z_index_hierarchy(self) -> None:
        css = re.sub(r"/\*.*?\*/", "", STYLES_CSS_PATH.read_text(encoding="utf-8"), flags=re.DOTALL)
        self.assertRegex(
            css,
            r"html\.is-maximized\s+\.window-shell\s*,\s*html\.is-fullscreen\s+\.window-shell\s*,\s*html\.is-tiled\s+\.window-shell\s*\{[^}]*border-radius\s*:\s*0\s*;",
        )
        self.assertIn("html.is-maximized #btn-win-close::after", css)
        self.assertIn("html.is-fullscreen #btn-win-close::after", css)

        def _z_of(selector_token: str) -> int:
            pattern = re.escape(selector_token) + r"[^{]*\{[^}]*?z-index\s*:\s*(\d+)\s*;"
            m = re.search(pattern, css)
            self.assertIsNotNone(m, f"Missing z-index for {selector_token}")
            return int(m.group(1))  # type: ignore[union-attr]

        z_menubar = _z_of(".menubar")
        z_modal = _z_of(".modal-backdrop")
        z_portal = _z_of(".glass-select-portal")
        z_tele = _z_of(".telemetry-popover")
        z_cmd = _z_of(".cmd-palette-backdrop")
        z_drop = _z_of(".drop-overlay")
        z_toast = _z_of(".toast-stack")
        self.assertLess(z_menubar, z_modal)
        self.assertLess(z_modal, z_portal)
        self.assertLess(z_portal, z_tele)
        self.assertLess(z_tele, z_cmd)
        self.assertLess(z_cmd, z_drop)
        self.assertLess(z_drop, z_toast)

    def test_v171_drop_guard_i18n_keys_across_all_12_languages(self) -> None:
        translations = _load_i18n_translations()
        self.assertEqual(set(translations.keys()), set(ALL_12_LANGS))
        required_keys = (
            "drop.unsupported_title",
            "drop.unsupported_msg",
            "drop.file_too_large_title",
            "drop.file_too_large_msg",
            "drop.torrent_failed_title",
            "drop.analyze_failed_title",
        )
        for lang in ALL_12_LANGS:
            table = translations[lang]
            for key in required_keys:
                self.assertIn(key, table, f"Missing {key} in {lang}")
                self.assertTrue(table[key].strip(), f"Empty {key} in {lang}")
            tokens = set(re.findall(r"\{(\w+)\}", table["drop.file_too_large_msg"]))
            self.assertEqual(tokens, {"name", "size", "limit"}, f"Placeholder mismatch in {lang}")


@unittest.skipIf(JSC is None, "JavaScriptCore 6.0 unavailable on this platform")
class V171JscFrontendTests(unittest.TestCase):
    """JSC 6.0 behavioral tests for OOM/binary drop guard, #dl-queue-summary edge cases, and window state."""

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
            "app": {"name": "AetherDL", "version": "1.7.1", "developer": "N3K0CH1", "tagline": ""},
            "settings": {
                "language": "en",
                "theme": "dark",
                "download_dir": "/tmp",
                "chunks_per_download": 3,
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

    def test_drag_drop_binary_and_oversized_guard_prevents_filereader_oom_and_preserves_modals(self) -> None:
        ctx = self._boot({"settings": {"language": "de"}})
        res = self._eval_json(
            ctx,
            r"""(() => {
              const api = globalThis.__AETHER_HOOK__;
              let fileReaderCalls = 0;
              globalThis.FileReader = class MockFileReader {
                readAsDataURL(f) {
                  fileReaderCalls++;
                  this.result = "data:application/x-bittorrent;base64,ZDEwOmFubm91bmNlZGU=";
                  if (this.onload) this.onload();
                }
                readAsText(f) {
                  fileReaderCalls++;
                  this.result = "https://example.org/from-reader.bin";
                  if (this.onload) this.onload();
                }
              };

              // 1. Unit classification checks across 4 GB binaries, >32 MiB .torrent, >16 MiB .txt, and valid files
              const fourGb = 4 * 1024 * 1024 * 1024;
              const isoVerdict = api.classifyDroppedFile({ name: "ubuntu-26.04.iso", size: fourGb, type: "text/plain" });
              const mp4Verdict = api.classifyDroppedFile({ name: "4k-capture.mp4", size: fourGb, type: "video/mp4" });
              const zipVerdict = api.classifyDroppedFile({ name: "backup.zip", size: fourGb, type: "application/zip" });
              const exeVerdict = api.classifyDroppedFile({ name: "setup.exe", size: 80 * 1024 * 1024, type: "" });
              const hugeTorrent = api.classifyDroppedFile({ name: "giant.torrent", size: 33 * 1024 * 1024, type: "" });
              const okTorrent30M = api.classifyDroppedFile({ name: "dataset.torrent", size: 30 * 1024 * 1024, type: "" });
              const hugeTxt = api.classifyDroppedFile({ name: "huge.txt", size: 17 * 1024 * 1024, type: "text/plain" });
              const okTxt12M = api.classifyDroppedFile({ name: "mirrors.urls", size: 12 * 1024 * 1024, type: "text/plain" });

              const readToasts = () =>
                (document.querySelector("#toast-stack").children || [])
                  .map((c) => `${c.innerHTML || ""} ${c.textContent || ""}`)
                  .join("\n");
              api.openModal("Test Modal", "<p>Keep me open on rejected drop</p>");
              globalThis.__IPC_CALLS__.length = 0;
              let fileTextCalled = 0;
              document.dispatchEvent(new Event("drop", {
                bubbles: true,
                cancelable: true,
                dataTransfer: {
                  types: ["Files", "text/uri-list"],
                  files: [{
                    name: "ubuntu-26.04.iso",
                    size: fourGb,
                    type: "application/x-iso9660-image",
                    text() { fileTextCalled++; throw new Error("Must never read 4 GB ISO"); },
                  }],
                  getData(k) { return k === "text/uri-list" ? "file:///home/user/ubuntu-26.04.iso" : ""; },
                },
              }));
              const toastAfterIso = readToasts();
              const modalOpenAfterRejected = !document.querySelector("#modal-backdrop").classList.contains("hidden");
              const ipcAfterIso = globalThis.__IPC_CALLS__.length;

              // 3. Drop an oversized 40 MiB .torrent -> must NOT invoke FileReader, must show localized German size limit toast
              document.dispatchEvent(new Event("drop", {
                bubbles: true,
                cancelable: true,
                dataTransfer: {
                  types: ["Files"],
                  files: [{
                    name: "huge_pack.torrent",
                    size: 40 * 1024 * 1024,
                    type: "application/x-bittorrent",
                    text() { fileTextCalled++; throw new Error("Must never read 40 MiB torrent"); },
                  }],
                  getData() { return "C:\\Users\\Alex\\Downloads\\huge_pack.torrent"; },
                },
              }));
              const toastAfterBigTor = readToasts();
              const ipcAfterBigTor = globalThis.__IPC_CALLS__.length;

              // 4. Dragenter + Escape while Command Palette is open -> dismisses drop overlay with preventDefault, preserves Command Palette
              api.closeModal(false);
              api.openCommandPalette();
              document.dispatchEvent(new Event("dragenter", { bubbles: true, cancelable: true, dataTransfer: { types: ["Files"] } }));
              const overlayShownOverCmd = !document.querySelector("#drop-zone-overlay").classList.contains("hidden");
              const escEv = new Event("keydown", { key: "Escape", bubbles: true, cancelable: true });
              document.dispatchEvent(escEv);
              const overlayHiddenAfterEsc = document.querySelector("#drop-zone-overlay").classList.contains("hidden");
              const cmdPreservedAfterEsc = !document.querySelector("#cmd-palette-backdrop").classList.contains("hidden");

              // 5. Valid URL drop while Command Palette is open -> closes Command Palette & routes to LinkGrabber
              document.dispatchEvent(new Event("drop", {
                bubbles: true,
                cancelable: true,
                dataTransfer: {
                  types: ["text/uri-list"],
                  files: [],
                  getData(k) { return k === "text/uri-list" ? "https://cdn.example.org/release.tar.zst" : ""; },
                },
              }));
              const cmdClosedOnValidDrop = document.querySelector("#cmd-palette-backdrop").classList.contains("hidden");
              const grabCall = globalThis.__IPC_CALLS__.find((c) => c.action === "grab_links");

              return {
                maxTorrent: api.MAX_TORRENT_DROP_BYTES,
                maxText: api.MAX_TEXT_DROP_BYTES,
                isoKind: isoVerdict.kind,
                mp4Kind: mp4Verdict.kind,
                zipKind: zipVerdict.kind,
                exeKind: exeVerdict.kind,
                hugeTorrentKind: hugeTorrent.kind,
                okTorrent30MKind: okTorrent30M.kind,
                hugeTxtKind: hugeTxt.kind,
                okTxt12MKind: okTxt12M.kind,
                fileReaderCalls,
                fileTextCalled,
                toastAfterIso,
                modalOpenAfterRejected,
                ipcAfterIso,
                toastAfterBigTor,
                ipcAfterBigTor,
                overlayShownOverCmd,
                escDefaultPrevented: escEv.defaultPrevented,
                overlayHiddenAfterEsc,
                cmdPreservedAfterEsc,
                cmdClosedOnValidDrop,
                activeViewAfterValidDrop: api.state.activeView,
                grabText: grabCall ? grabCall.payload.text : null,
              };
            })()""",
        )
        self.assertEqual(res["maxTorrent"], 32 * 1024 * 1024)
        self.assertEqual(res["maxText"], 16 * 1024 * 1024)
        self.assertEqual(res["isoKind"], "unsupported_binary")
        self.assertEqual(res["mp4Kind"], "unsupported_binary")
        self.assertEqual(res["zipKind"], "unsupported_binary")
        self.assertEqual(res["exeKind"], "unsupported_binary")
        self.assertEqual(res["hugeTorrentKind"], "too_large")
        self.assertEqual(res["okTorrent30MKind"], "torrent")
        self.assertEqual(res["hugeTxtKind"], "too_large")
        self.assertEqual(res["okTxt12MKind"], "text")
        self.assertEqual(res["fileReaderCalls"], 0)
        self.assertEqual(res["fileTextCalled"], 0)
        self.assertIn("Nicht unterstützte Datei abgelegt", res["toastAfterIso"])
        self.assertIn("bis 32 MB", res["toastAfterIso"])
        self.assertIn("bis 16 MB", res["toastAfterIso"])
        self.assertTrue(res["modalOpenAfterRejected"])
        self.assertEqual(res["ipcAfterIso"], 0)
        self.assertIn("Datei zu groß zum Importieren", res["toastAfterBigTor"])
        self.assertIn("huge_pack.torrent", res["toastAfterBigTor"])
        self.assertIn("32.0 MB", res["toastAfterBigTor"])
        self.assertEqual(res["ipcAfterBigTor"], 0)
        self.assertTrue(res["overlayShownOverCmd"])
        self.assertTrue(res["escDefaultPrevented"])
        self.assertTrue(res["overlayHiddenAfterEsc"])
        self.assertTrue(res["cmdPreservedAfterEsc"])
        self.assertTrue(res["cmdClosedOnValidDrop"])
        self.assertEqual(res["activeViewAfterValidDrop"], "grabber")
        self.assertEqual(res["grabText"], "https://cdn.example.org/release.tar.zst")

        # 6. Verify valid <= 32 MiB .torrent and valid <= 16 MiB .txt drops ARE accepted and invoke IPC cleanly
        self._eval_json(
            ctx,
            r"""(() => {
              globalThis.__IPC_CALLS__.length = 0;
              document.dispatchEvent(new Event("drop", {
                bubbles: true,
                cancelable: true,
                dataTransfer: {
                  types: ["Files"],
                  files: [
                    { name: "valid_24m.torrent", size: 24 * 1024 * 1024, type: "application/x-bittorrent" },
                    {
                      name: "valid_10m.txt",
                      size: 10 * 1024 * 1024,
                      type: "text/plain",
                      text: () => Promise.resolve("https://mirror.example.org/valid-from-10m.tar.xz"),
                    },
                  ],
                  getData: () => "",
                },
              }));
              return true;
            })()""",
        )
        accepted = self._eval_json(
            ctx,
            r"""(() => ({
              torCall: globalThis.__IPC_CALLS__.find((c) => c.action === "grab_torrent_b64") || null,
              txtCall: globalThis.__IPC_CALLS__.find((c) => c.action === "grab_links") || null,
            }))()""",
        )
        self.assertIsNotNone(accepted["torCall"])
        self.assertEqual(accepted["torCall"]["payload"]["filename"], "valid_24m.torrent")
        self.assertIsNotNone(accepted["txtCall"])
        self.assertEqual(accepted["txtCall"]["payload"]["text"], "https://mirror.example.org/valid-from-10m.tar.xz")

    def test_queue_summary_seeding_livestream_unknown_size_overflow_and_nan_guards(self) -> None:
        ctx = self._boot()
        res = self._eval_json(
            ctx,
            r"""(() => {
              const api = globalThis.__AETHER_HOOK__;
              const pill = document.querySelector("#dl-queue-summary");
              const snap = () => ({ hidden: pill.classList.contains("hidden"), text: pill.textContent });

              // 1. Only BitTorrent seeding active (speed_bps === 0) -> must hide cleanly
              api.state.totalSpeedBps = 0;
              api.state.downloads = [
                { id: "s1", status: "seeding", total_bytes: 4_000_000_000, downloaded_bytes: 4_000_000_000, speed_bps: 0, upload_bps: 5_000_000 },
              ];
              api.renderQueueSummary();
              const onlySeeding = snap();

              // 2. Seeding + active known-size download -> seeding bytes excluded
              const mb = 1024 * 1024;
              api.state.totalSpeedBps = 10 * mb;
              api.state.downloads = [
                { id: "s1", status: "seeding", total_bytes: 4000 * mb, downloaded_bytes: 4000 * mb, speed_bps: 0, upload_bps: 5 * mb },
                { id: "d1", status: "downloading", total_bytes: 500 * mb, downloaded_bytes: 100 * mb, speed_bps: 10 * mb, eta_seconds: 40 },
              ];
              api.renderQueueSummary();
              const seedingPlusKnown = snap();

              // 3. Livestream alone & unknown-size stream alone -> hidden, never 0 B / ~0s / Infinity
              api.state.totalSpeedBps = 25 * mb;
              api.state.downloads = [
                { id: "live1", status: "downloading", is_live: true, total_bytes: 0, downloaded_bytes: 50 * mb, speed_bps: 25 * mb },
                { id: "unk1", status: "downloading", is_live: false, total_bytes: 0, downloaded_bytes: 12 * mb, speed_bps: 8 * mb },
              ];
              api.renderQueueSummary();
              const liveAndUnknownAlone = snap();

              // 4. Livestream at 20 MB/s + known-size download stalled at 0 B/s -> NO speed contamination from totalSpeedBps!
              api.state.totalSpeedBps = 20 * mb;
              api.state.downloads = [
                { id: "live1", status: "downloading", is_live: true, total_bytes: 0, downloaded_bytes: 80 * mb, speed_bps: 20 * mb },
                { id: "d2", status: "downloading", is_live: false, total_bytes: 200 * mb, downloaded_bytes: 50 * mb, speed_bps: 0, eta_seconds: 0 },
              ];
              api.renderQueueSummary();
              const livePlusStalledKnown = snap();

              // 5. Unknown-size stream at 30 MB/s + known-size download at 2 MB/s -> ETA uses 2 MB/s (~50s), NOT 32 MB/s (~4s)!
              api.state.totalSpeedBps = 32 * mb;
              api.state.downloads = [
                { id: "unk1", status: "downloading", is_live: false, total_bytes: 0, downloaded_bytes: 40 * mb, speed_bps: 30 * mb },
                { id: "d3", status: "downloading", is_live: false, total_bytes: 100 * mb, downloaded_bytes: 0, speed_bps: 2 * mb, eta_seconds: 50 },
              ];
              api.renderQueueSummary();
              const unknownPlusMovingKnown = snap();

              // 6. Multiple downloads where one has downloaded_bytes > total_bytes momentarily before Content-Length refresh
              api.state.totalSpeedBps = 5 * mb;
              api.state.downloads = [
                { id: "over1", status: "downloading", is_live: false, total_bytes: 100 * mb, downloaded_bytes: 140 * mb, speed_bps: 3 * mb },
                { id: "d4", status: "downloading", is_live: false, total_bytes: 80 * mb, downloaded_bytes: 20 * mb, speed_bps: 2 * mb },
              ];
              api.renderQueueSummary();
              const overflowPlusKnown = snap();

              // 7. All active downloads have downloaded_bytes > total_bytes -> hides cleanly (never "0 B")
              api.state.downloads = [
                { id: "over1", status: "downloading", is_live: false, total_bytes: 100 * mb, downloaded_bytes: 140 * mb, speed_bps: 3 * mb },
              ];
              api.renderQueueSummary();
              const onlyOverflow = snap();

              // 8. NaN / Infinity / negative guards on formatters & progressVisualState
              return {
                onlySeeding,
                seedingPlusKnown,
                liveAndUnknownAlone,
                livePlusStalledKnown,
                unknownPlusMovingKnown,
                overflowPlusKnown,
                onlyOverflow,
                fmtBytesNaN: api.formatBytes(NaN),
                fmtBytesInf: api.formatBytes(Infinity),
                fmtBytesNeg: api.formatBytes(-1024),
                fmtEtaNaN: api.formatEta(NaN),
                fmtEtaInf: api.formatEta(Infinity),
                fmtEtaZero: api.formatEta(0),
                fmtCdNaN: api.formatCountdown(NaN),
                fmtCdInf: api.formatCountdown(Infinity),
                fmtBrNaN: api.formatBitrate(NaN),
                progPctOver: api.progressVisualState({ status: "downloading", total_bytes: 100, downloaded_bytes: 250 }).pctText,
                progPctNaN: api.progressVisualState({ status: "downloading", total_bytes: NaN, downloaded_bytes: NaN }).pctText,
              };
            })()""",
        )
        self.assertTrue(res["onlySeeding"]["hidden"])
        self.assertEqual(res["onlySeeding"]["text"], "")
        self.assertFalse(res["seedingPlusKnown"]["hidden"])
        self.assertEqual(res["seedingPlusKnown"]["text"], "Remaining: 400 MB • ~40s")
        self.assertTrue(res["liveAndUnknownAlone"]["hidden"])
        self.assertFalse(res["livePlusStalledKnown"]["hidden"])
        self.assertEqual(res["livePlusStalledKnown"]["text"], "Remaining: 150 MB")
        self.assertNotIn("~", res["livePlusStalledKnown"]["text"])
        self.assertFalse(res["unknownPlusMovingKnown"]["hidden"])
        self.assertEqual(res["unknownPlusMovingKnown"]["text"], "Remaining: 100 MB • ~50s")
        self.assertFalse(res["overflowPlusKnown"]["hidden"])
        self.assertEqual(res["overflowPlusKnown"]["text"], "Remaining: 60.0 MB • ~30s")
        self.assertTrue(res["onlyOverflow"]["hidden"])

        self.assertEqual(res["fmtBytesNaN"], "0 B")
        self.assertEqual(res["fmtBytesInf"], "0 B")
        self.assertEqual(res["fmtBytesNeg"], "0 B")
        self.assertEqual(res["fmtEtaNaN"], "--")
        self.assertEqual(res["fmtEtaInf"], "--")
        self.assertEqual(res["fmtEtaZero"], "--")
        self.assertEqual(res["fmtCdNaN"], "00:00")
        self.assertEqual(res["fmtCdInf"], "00:00")
        self.assertEqual(res["fmtBrNaN"], "")
        self.assertEqual(res["progPctOver"], "100%")
        self.assertEqual(res["progPctNaN"], "…")

    def test_window_state_changed_classes_cursor_cleanup_and_localized_restore_label(self) -> None:
        ctx = self._boot()
        res = self._eval_json(
            ctx,
            r"""(() => {
              const api = globalThis.__AETHER_HOOK__;
              const root = document.documentElement;
              root.style.cursor = "ne-resize";
              window.AetherBridge.onEvent("window_state_changed", { maximized: true, fullscreen: false, tiled: true });
              const isMaxOn = root.classList.contains("is-maximized");
              const isTiledOn = root.classList.contains("is-tiled");
              const cursorCleared = root.style.cursor;
              const titleEn = document.querySelector("#btn-win-max").title;
              const ariaEn = document.querySelector("#btn-win-max").getAttribute("aria-label");

              // Switch language while maximized -> Restore label must stay Restore (German "Wiederherstellen"), not Maximize
              api.updateSetting("language", "de");
              const titleDe = document.querySelector("#btn-win-max").title;
              const ariaDe = document.querySelector("#btn-win-max").getAttribute("aria-label");

              window.AetherBridge.onEvent("window_state_changed", { maximized: false, fullscreen: false, tiled: false });
              const isMaxOff = !root.classList.contains("is-maximized");
              const isTiledOff = !root.classList.contains("is-tiled");
              const titleRestoredDe = document.querySelector("#btn-win-max").title;
              return { isMaxOn, isTiledOn, cursorCleared, titleEn, ariaEn, titleDe, ariaDe, isMaxOff, isTiledOff, titleRestoredDe };
            })()""",
        )
        self.assertTrue(res["isMaxOn"])
        self.assertTrue(res["isTiledOn"])
        self.assertEqual(res["cursorCleared"], "")
        self.assertEqual(res["titleEn"], "Restore")
        self.assertEqual(res["ariaEn"], "Restore")
        self.assertNotEqual(res["titleDe"], res["titleRestoredDe"])
        self.assertEqual(res["titleDe"], res["ariaDe"])
        self.assertTrue(res["isMaxOff"])
        self.assertTrue(res["isTiledOff"])


@unittest.skipIf(gi is None, "GTK4/WebKitGTK 6.0 unavailable on this platform")
class V171HeadlessWebKitGtkTests(unittest.TestCase):
    """Real offscreen WebKitGTK 6.0 verification of maximized border-radius:0 and (width-1, 0) close hit target."""

    def test_maximized_border_radius_zero_and_top_right_corner_close_hit_target(self) -> None:
        has_display = bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
        xvfb_bin = None if has_display else shutil.which("xvfb-run")
        if not has_display and not xvfb_bin:
            self.skipTest("No X11/Wayland display or xvfb-run available for WebKitGTK 6.0")
        if os.environ.get("_AETHER_WEBKIT_V171_SUBPROC") != "1":
            env = dict(os.environ)
            env["_AETHER_WEBKIT_V171_SUBPROC"] = "1"
            cmd = [
                sys.executable,
                "-W",
                "default",
                "-m",
                "unittest",
                "tests.test_v171_ui_bridge_capture.V171HeadlessWebKitGtkTests.test_maximized_border_radius_zero_and_top_right_corner_close_hit_target",
            ]
            if xvfb_bin:
                cmd = [xvfb_bin, "-a", *cmd]
            proc = subprocess.run(
                cmd,
                cwd=str(REPO_ROOT),
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=45,
            )
            self.assertEqual(proc.returncode, 0, f"Headless WebKitGTK subprocess failed:\n{proc.stdout}\n{proc.stderr}")
            return

        Gtk.init()
        loop = GLib.MainLoop()
        result_box: dict[str, Any] = {}

        win = Gtk.Window()
        win.set_default_size(1280, 820)
        ucm = WebKit.UserContentManager()
        webview = WebKit.WebView(user_content_manager=ucm)
        win.set_child(webview)

        def _on_msg(_ucm: Any, js_res: Any) -> None:
            raw = js_res.to_string() if hasattr(js_res, "to_string") else js_res.get_js_value().to_string()
            msg = json.loads(raw)
            if msg.get("action") == "init":
                payload = {
                    "app": {"name": "AetherDL", "version": "1.7.1", "platform": "windows"},
                    "settings": {"language": "en", "theme": "dark", "download_dir": "C:\\Downloads", "chunks_per_download": 32},
                    "downloads": [],
                    "grabbed": [],
                    "proxies": [],
                    "proxy_summary": {"mode": "off", "total_proxies": 0, "enabled_proxies": 0, "healthy_proxies": 0},
                    "maximized": False,
                    "fullscreen": False,
                    "tiled": False,
                }
                script = f"window.AetherBridge.onResponse({json.dumps(msg['reqId'])}, true, {json.dumps(payload)}, null);"
                webview.evaluate_javascript(script, -1, None, None, None, None)

        ucm.register_script_message_handler("aether", None)
        ucm.connect("script-message-received::aether", _on_msg)

        probe_js = r"""
        (() => {
          const shell = document.getElementById("window-shell");
          const closeBtn = document.getElementById("btn-win-close");
          const maxBtn = document.getElementById("btn-win-max");
          const radiusRestored = getComputedStyle(shell).borderTopRightRadius;

          window.AetherBridge.onEvent("window_state_changed", { maximized: true, fullscreen: false, tiled: false });
          const radiusMaximized = getComputedStyle(shell).borderTopRightRadius;
          const cornerEl = document.elementFromPoint(window.innerWidth - 1, 0);
          const cornerHitsClose = !!(cornerEl && (cornerEl === closeBtn || closeBtn.contains(cornerEl)));

          const maxRect = maxBtn.getBoundingClientRect();
          const maxCenterEl = document.elementFromPoint(
            Math.floor(maxRect.left + maxRect.width / 2),
            Math.floor(maxRect.top + maxRect.height / 2)
          );
          const maxBtnUnobstructed = !!(maxCenterEl && (maxCenterEl === maxBtn || maxBtn.contains(maxCenterEl)));

          window.AetherBridge.onEvent("window_state_changed", { maximized: false, fullscreen: false, tiled: false });
          const cornerAfterRestore = document.elementFromPoint(window.innerWidth - 1, 0);
          const cornerFreeWhenRestored = !(cornerAfterRestore && (cornerAfterRestore === closeBtn || closeBtn.contains(cornerAfterRestore)));

          return JSON.stringify({
            radiusRestored,
            radiusMaximized,
            cornerHitsClose,
            maxBtnUnobstructed,
            cornerFreeWhenRestored,
          });
        })()
        """

        def _run_probe() -> bool:
            def _done(wv: Any, task: Any) -> None:
                try:
                    val = wv.evaluate_javascript_finish(task)
                    result_box["data"] = json.loads(val.to_string())
                except Exception as exc:  # noqa: BLE001
                    result_box["error"] = str(exc)
                finally:
                    loop.quit()

            webview.evaluate_javascript(probe_js, -1, None, None, None, _done)
            return False

        def _on_load(_wv: Any, load_event: Any) -> None:
            if load_event == WebKit.LoadEvent.FINISHED:
                GLib.timeout_add(250, _run_probe)

        webview.connect("load-changed", _on_load)
        GLib.timeout_add_seconds(15, lambda: (result_box.setdefault("error", "timeout"), loop.quit(), False)[2])
        win.present()
        webview.load_uri(INDEX_HTML_PATH.as_uri())
        loop.run()
        win.destroy()

        self.assertNotIn("error", result_box, f"WebKitGTK probe error: {result_box.get('error')}")
        data = result_box["data"]
        self.assertEqual(data["radiusRestored"], "20px")
        self.assertEqual(data["radiusMaximized"], "0px")
        self.assertTrue(data["cornerHitsClose"], f"Top-right pixel (width-1, 0) did not hit #btn-win-close: {data}")
        self.assertTrue(data["maxBtnUnobstructed"])
        self.assertTrue(data["cornerFreeWhenRestored"])


class V171BridgeAndCaptureTests(unittest.TestCase):
    """Cross-platform Bridge & WebCapture tests (run natively on Linux and under simulated win32)."""

    def test_bridge_file_import_size_and_binary_guards_and_32_chunk_settings(self) -> None:
        with managed_download_manager() as (tmp, db, cfg, mgr):
            win = _StubWindow()
            bridge = Bridge(win, db, mgr, cfg)  # type: ignore[arg-type]
            try:
                # 1. Settings round-trip preserves chunks_per_download = 32 without clamping to 16
                upd = bridge._execute_action("update_settings", {"chunks_per_download": 32})
                self.assertEqual(upd["settings"]["chunks_per_download"], 32)
                self.assertEqual(bridge.settings.chunks_per_download, 32)
                upd_clamped = bridge._execute_action("update_settings", {"chunks_per_download": 99})
                self.assertEqual(upd_clamped["settings"]["chunks_per_download"], 32)

                # 2. _decode_bounded_torrent_b64 & grab_torrent_b64 reject > 32 MiB BEFORE allocating full b64decode
                oversized_b64 = "A" * (((MAX_TORRENT_IMPORT_BYTES + 2) // 3) * 4 + 8192)
                with patch.object(bridge_mod.base64, "b64decode") as mock_b64dec:
                    with self.assertRaises(ValueError) as ctx_exc:
                        bridge._execute_action("grab_torrent_b64", {"data": oversized_b64, "filename": "huge.torrent"})
                    self.assertIn("32 MB", str(ctx_exc.exception))
                    mock_b64dec.assert_not_called()

                    win.replies.clear()
                    bridge._handle_imported_file("req-big-b64", f"torrent-b64://{oversized_b64}", "huge.torrent")
                    self.assertEqual(len(win.replies), 1)
                    self.assertFalse(win.replies[0][1])
                    self.assertIn("32 MB", str(win.replies[0][3]))
                    mock_b64dec.assert_not_called()

                # 3. __FILE_PATH__ binary extension rejection (.iso, .mp4, .zip, .exe) without reading into grab_links
                iso_file = Path(tmp) / "movie.iso"
                iso_file.write_bytes(b"ISO9660_BINARY_HEADER\x00\x01\x02")
                win.replies.clear()
                with patch.object(bridge, "grab_links_from_text") as mock_grab_txt:
                    bridge._handle_imported_file("req-iso", f"__FILE_PATH__:{iso_file}", "movie.iso")
                    mock_grab_txt.assert_not_called()
                self.assertFalse(win.replies[0][1])
                self.assertIn("Unsupported binary file", str(win.replies[0][3]))

                # 4. Extensionless NUL-byte binary file rejected cleanly
                nul_file = Path(tmp) / "mystery_blob"
                nul_file.write_bytes(b"\x7fELF\x02\x01\x01\x00https://evil.example/ignored")
                win.replies.clear()
                with patch.object(bridge, "grab_links_from_text") as mock_grab_nul:
                    bridge._handle_imported_file("req-nul", f"__FILE_PATH__:{nul_file}", "mystery_blob")
                    mock_grab_nul.assert_not_called()
                self.assertFalse(win.replies[0][1])
                self.assertIn("Unsupported binary file", str(win.replies[0][3]))

                # 5. 12 MiB .torrent file (above old 10 MB cap, within new 32 MiB cap) succeeds; 33 MiB .torrent rejected
                tor_ok = Path(tmp) / "dataset_12m.torrent"
                tor_ok.write_bytes(b"d" + (b"0" * (12 * 1024 * 1024)) + b"e")
                win.replies.clear()
                with patch.object(bridge, "grab_torrent_bytes", return_value=1) as mock_gt:
                    bridge._handle_imported_file("req-t12", f"__FILE_PATH__:{tor_ok}", tor_ok.name)
                    mock_gt.assert_called_once()
                self.assertTrue(win.replies[0][1])
                tor_ok.unlink()

                tor_too_big = Path(tmp) / "too_big.torrent"
                with tor_too_big.open("wb") as fh:
                    fh.seek(MAX_TORRENT_IMPORT_BYTES)
                    fh.write(b"X")
                win.replies.clear()
                bridge._handle_imported_file("req-t33", f"__FILE_PATH__:{tor_too_big}", tor_too_big.name)
                self.assertFalse(win.replies[0][1])
                self.assertIn("32 MB", str(win.replies[0][3]))
                tor_too_big.unlink()

                # 6. 8 MiB text link file (above old 5 MB cap, within new 16 MiB cap) succeeds; >16 MiB rejected
                txt_ok = Path(tmp) / "mirrors_8m.txt"
                line = b"https://example.org/file.bin\n"
                txt_ok.write_bytes(line * ((8 * 1024 * 1024) // len(line)))
                win.replies.clear()
                with patch.object(bridge, "grab_links_from_text", return_value=1) as mock_gl:
                    bridge._handle_imported_file("req-txt8", f"__FILE_PATH__:{txt_ok}", txt_ok.name)
                    mock_gl.assert_called_once()
                self.assertTrue(win.replies[0][1])
                txt_ok.unlink()

                txt_too_big = Path(tmp) / "huge_links.txt"
                with txt_too_big.open("wb") as fh:
                    fh.seek(MAX_TEXT_IMPORT_BYTES)
                    fh.write(b"X")
                win.replies.clear()
                bridge._handle_imported_file("req-txt17", f"__FILE_PATH__:{txt_too_big}", txt_too_big.name)
                self.assertFalse(win.replies[0][1])
                self.assertIn("16 MB", str(win.replies[0][3]))
                txt_too_big.unlink()

                # Direct string content > 16 MiB, grab_links > 16 MiB, instant_download > 16 MiB, and _handle_paste_and_grab > 16 MiB rejected
                oversized_str = "a" * (MAX_TEXT_IMPORT_BYTES + 16)
                win.replies.clear()
                bridge._handle_imported_file("req-raw17", oversized_str, "huge.txt")
                self.assertFalse(win.replies[0][1])
                self.assertIn("16 MB", str(win.replies[0][3]))
                with patch.object(bridge, "grab_links_from_text") as mock_gl_bypass:
                    with self.assertRaises(ValueError) as exc_gl:
                        bridge._execute_action("grab_links", {"text": oversized_str})
                    self.assertIn("16 MB", str(exc_gl.exception))

                    with self.assertRaises(ValueError) as exc_inst:
                        bridge._execute_action("instant_download", {"text": oversized_str})
                    self.assertIn("16 MB", str(exc_inst.exception))

                    win.replies.clear()
                    bridge._handle_paste_and_grab("req-paste17", oversized_str, instant=False)
                    self.assertFalse(win.replies[0][1])
                    self.assertIn("16 MB", str(win.replies[0][3]))

                    win.replies.clear()
                    bridge._handle_paste_and_grab("req-paste17-inst", oversized_str, instant=True)
                    self.assertFalse(win.replies[0][1])
                    self.assertIn("16 MB", str(win.replies[0][3]))
                    mock_gl_bypass.assert_not_called()

                with self.assertRaises(ValueError):
                    bridge.grab_links_from_text(oversized_str)

                # 7. UTF-16LE BOM link file (PowerShell Out-File / Notepad) imports cleanly without false NUL rejection
                utf16_file = Path(tmp) / "ps_links.txt"
                utf16_file.write_bytes("https://example.org/win-powershell.zip\r\n".encode("utf-16"))
                win.replies.clear()
                with patch.object(bridge, "grab_links_from_text", return_value=1) as mock_u16:
                    bridge._handle_imported_file("req-u16", f"__FILE_PATH__:{utf16_file}", utf16_file.name)
                    mock_u16.assert_called_once()
                    self.assertIn("https://example.org/win-powershell.zip", mock_u16.call_args[0][0])
                self.assertTrue(win.replies[0][1])

                # 8. window_begin_resize action routes cleanly through Bridge.handle_message
                resized_edges: list[str] = []
                win.window_begin_resize = lambda e: resized_edges.append(e)  # type: ignore[attr-defined]
                win.replies.clear()
                bridge.handle_message(json.dumps({"reqId": "req-rsz", "action": "window_begin_resize", "payload": {"edge": "se"}}))
                self.assertEqual(resized_edges, ["se"])
                self.assertTrue(win.replies[0][1])
            finally:
                bridge.shutdown()

    def test_open_file_and_open_folder_single_file_vs_multifile_torrent_directory(self) -> None:
        with managed_download_manager() as (tmp, db, cfg, mgr):
            win = _StubWindow()
            bridge = Bridge(win, db, mgr, cfg)  # type: ignore[arg-type]
            try:
                # 1. Empty path in open_file MUST raise FileNotFoundError (never resolve Path("") -> CWD ".")
                with patch.object(bridge_mod, "open_path") as mock_open_cwd:
                    with self.assertRaises(FileNotFoundError):
                        bridge._execute_action("open_file", {"path": ""})
                    mock_open_cwd.assert_not_called()

                # 2. Completed single file: open_file opens file, open_folder reveals file
                single_file = Path(tmp) / "ubuntu-single.iso"
                single_file.write_bytes(b"ISO")
                single_item = DownloadItem(
                    id="dl-single",
                    url="magnet:?xt=urn:btih:1111111111111111111111111111111111111111",
                    filename="ubuntu-single.iso",
                    save_dir=str(tmp),
                    engine="torrent",
                    status="completed",
                )
                # 3. Completed multi-file torrent directory (including .torrent suffix fallback!)
                multi_dir = Path(tmp) / "Ubuntu-26.04-Pack"
                multi_dir.mkdir(parents=True, exist_ok=True)
                (multi_dir / "README.txt").write_text("pack", encoding="utf-8")
                multi_item = DownloadItem(
                    id="dl-multi",
                    url="magnet:?xt=urn:btih:2222222222222222222222222222222222222222",
                    filename="Ubuntu-26.04-Pack",
                    save_dir=str(tmp),
                    engine="torrent",
                    status="completed",
                )
                multi_item_suffix = DownloadItem(
                    id="dl-multi-tor-ext",
                    url="/tmp/Ubuntu-26.04-Pack.torrent",
                    filename="Ubuntu-26.04-Pack.torrent",
                    save_dir=str(tmp),
                    engine="torrent",
                    status="completed",
                )
                with mgr._lock:
                    mgr._items[single_item.id] = single_item
                    mgr._items[multi_item.id] = multi_item
                    mgr._items[multi_item_suffix.id] = multi_item_suffix

                with patch.object(bridge_mod, "open_path", return_value=True) as mock_open:
                    self.assertEqual(bridge._execute_action("open_file", {"id": "dl-single"}), {"ok": True})
                    mock_open.assert_called_with(single_file)

                    self.assertEqual(
                        bridge._execute_action("open_file", {"path": str(multi_dir), "id": "dl-multi"}),
                        {"ok": True},
                    )
                    mock_open.assert_called_with(multi_dir)

                    # .torrent suffix on DownloadItem.filename resolves to completed multi-file torrent directory
                    self.assertEqual(
                        bridge._execute_action(
                            "open_file",
                            {"path": str(Path(tmp) / "Ubuntu-26.04-Pack.torrent"), "id": "dl-multi-tor-ext"},
                        ),
                        {"ok": True},
                    )
                    mock_open.assert_called_with(multi_dir)

                # open_folder on completed multi-file torrent directory reveals it (and falls back cleanly)
                with (
                    patch.object(bridge_mod, "reveal_in_file_manager", return_value=True) as mock_rev,
                    patch.object(bridge_mod, "open_path", return_value=True) as mock_open_fb,
                ):
                    self.assertEqual(
                        bridge._execute_action("open_folder", {"path": str(multi_dir), "id": "dl-multi"}),
                        {"ok": True},
                    )
                    mock_rev.assert_called_once_with(multi_dir)
                    mock_open_fb.assert_not_called()

                with (
                    patch.object(bridge_mod, "reveal_in_file_manager", return_value=False),
                    patch.object(bridge_mod, "open_path", return_value=True) as mock_open_fb2,
                ):
                    self.assertEqual(
                        bridge._execute_action("open_folder", {"path": str(multi_dir), "id": "dl-multi"}),
                        {"ok": True},
                    )
                    mock_open_fb2.assert_called_once_with(Path(tmp))

                # Plain "Open Downloads Folder" (path == download_dir, no item id) opens download_dir directly!
                with (
                    patch.object(bridge_mod, "reveal_in_file_manager") as mock_rev_plain,
                    patch.object(bridge_mod, "open_path", return_value=True) as mock_open_plain,
                ):
                    self.assertEqual(
                        bridge._execute_action("open_folder", {"path": str(tmp)}),
                        {"ok": True},
                    )
                    mock_rev_plain.assert_not_called()
                    mock_open_plain.assert_called_once_with(Path(tmp))
            finally:
                bridge.shutdown()

    def test_cdp_websocket_normalizes_localhost_to_ipv4_127_0_0_1(self) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        handshake_host_hdr: list[str] = []

        def _accept_once() -> None:
            try:
                conn, _ = srv.accept()
                with conn:
                    conn.settimeout(3.0)
                    req = b""
                    while b"\r\n\r\n" not in req:
                        chunk = conn.recv(4096)
                        if not chunk:
                            break
                        req += chunk
                    text = req.decode("ascii", errors="replace")
                    key = ""
                    for line in text.split("\r\n"):
                        if line.lower().startswith("host:"):
                            handshake_host_hdr.append(line.split(":", 1)[1].strip())
                        elif line.lower().startswith("sec-websocket-key:"):
                            key = line.split(":", 1)[1].strip()
                    accept = base64.b64encode(
                        hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
                    ).decode("ascii")
                    resp = (
                        "HTTP/1.1 101 Switching Protocols\r\n"
                        "Upgrade: websocket\r\n"
                        "Connection: Upgrade\r\n"
                        f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                    ).encode("ascii")
                    conn.sendall(resp)
            finally:
                srv.close()

        t = threading.Thread(target=_accept_once, daemon=True)
        t.start()

        connect_targets: list[tuple[str, int]] = []
        real_create_conn = socket.create_connection

        def _spy_create_conn(address: tuple[str, int], *args: Any, **kwargs: Any) -> socket.socket:
            connect_targets.append((str(address[0]), int(address[1])))
            return real_create_conn(address, *args, **kwargs)

        with patch.object(wc_mod.socket, "create_connection", side_effect=_spy_create_conn):
            ws = wc_mod._CdpWebSocket(f"ws://localhost:{port}/devtools/browser/win-edge-guid", timeout=3.0)
            ws.close()
        t.join(timeout=3.0)

        self.assertEqual(connect_targets, [("127.0.0.1", port)])
        self.assertEqual(handshake_host_hdr, [f"127.0.0.1:{port}"])

    def test_safe_rmtree_retries_windows_permission_error_and_clears_readonly_bits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp) / "profile-session-9222"
            cache_dir = profile / "Default" / "Cache"
            cache_dir.mkdir(parents=True, exist_ok=True)
            cookies_file = profile / "Default" / "Cookies"
            cookies_file.write_bytes(b"SQLite format 3\x00")
            # Make file read-only to test _clear_readonly handler on Python 3.12+ (onexc)
            os.chmod(cookies_file, stat.S_IREAD)

            real_rmtree = shutil.rmtree
            attempts = {"n": 0}

            def _flaky_win_rmtree(target: Any, *args: Any, **kwargs: Any) -> None:
                attempts["n"] += 1
                if attempts["n"] <= 3:
                    raise PermissionError(13, "WinError 32: The process cannot access Cookies")
                real_rmtree(target, *args, **kwargs)

            with patch.object(wc_mod.shutil, "rmtree", side_effect=_flaky_win_rmtree):
                wc_mod._safe_rmtree(profile, retries=6, delay=0.005)

            self.assertEqual(attempts["n"], 4)
            self.assertFalse(profile.exists())

    def test_strict_captcha_and_turnstile_non_interference_across_all_capture_scripts(self) -> None:
        for script_name, js_src in (
            ("CMP_AUTO_REJECT_JS", wc_mod.CMP_AUTO_REJECT_JS),
            ("ANTI_OVERLAY_POPUP_GUARD_JS", wc_mod.ANTI_OVERLAY_POPUP_GUARD_JS),
            ("FLOW_ASSISTANT_PROBE_JS", wc_mod.FLOW_ASSISTANT_PROBE_JS),
            ("HIDDEN_PROBE_JS", wc_mod.HIDDEN_PROBE_JS),
        ):
            for gate_marker in ("challenges.cloudflare.com", "turnstile", "hcaptcha", "recaptcha"):
                self.assertIn(gate_marker, js_src, f"{script_name} missing {gate_marker} gate check")
        for extra_turnstile_sel in ("#turnstile-wrapper", "#challenge-running", "#challenge-stage"):
            self.assertIn(extra_turnstile_sel, wc_mod.HIDDEN_PROBE_JS)
            self.assertIn(extra_turnstile_sel, wc_mod.FLOW_ASSISTANT_PROBE_JS)
        # Also verify link_analyzer raised HTTP .torrent cap to 32 MiB and bounded base64 candidate regex
        self.assertEqual(la_mod.MAX_TORRENT_ANALYSIS_BYTES, 32 * 1024 * 1024)
        self.assertIn("{8,16384}", la_mod.B64_CANDIDATE_REGEX.pattern)

    def test_link_analyzer_32mib_http_and_local_file_uri_torrent_caps(self) -> None:
        prefix_bencode = b"d8:announce19:http://t.local/ann4:infod6:lengthi1024e4:name8:test.bin12:piece lengthi16384e6:pieces"
        pieces_15m = 15 * 1024 * 1024
        valid_15m_head = prefix_bencode + str(pieces_15m).encode("ascii") + b":"
        total_15m_len = len(valid_15m_head) + pieces_15m + 2  # trailing "ee"

        class _V171TorrentHttpHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def _send_hdr(self, code: int = 200, extra: dict[str, str] | None = None) -> None:
                self.send_response(code)
                self.send_header("Content-Type", "application/x-bittorrent")
                for hk, hv in (extra or {}).items():
                    self.send_header(hk, hv)
                self.end_headers()

            def do_HEAD(self) -> None:  # noqa: N802
                if self.path.startswith("/15m-sized"):
                    self._send_hdr(200, {"Content-Length": str(total_15m_len)})
                elif self.path.startswith("/33m-sized"):
                    self._send_hdr(200, {"Content-Length": str(33 * 1024 * 1024)})
                else:
                    self._send_hdr(200)

            def do_GET(self) -> None:  # noqa: N802
                if self.headers.get("Range"):
                    self._send_hdr(206, {"Content-Range": "bytes 0-0/*", "Content-Length": "1"})
                    self.wfile.write(b"d")
                    return
                if self.path.startswith("/15m"):
                    extra = {"Content-Length": str(total_15m_len)} if "sized" in self.path else None
                    self._send_hdr(200, extra)
                    try:
                        self.wfile.write(valid_15m_head)
                        blk = b"\xaa" * 65536
                        rem = pieces_15m
                        while rem > 0:
                            n = min(len(blk), rem)
                            self.wfile.write(blk[:n])
                            rem -= n
                        self.wfile.write(b"ee")
                    except (BrokenPipeError, ConnectionResetError):
                        pass
                elif self.path.startswith("/33m"):
                    extra = {"Content-Length": str(33 * 1024 * 1024)} if "sized" in self.path else None
                    self._send_hdr(200, extra)
                    try:
                        self.wfile.write(b"d4:data")
                        blk = b"x" * 65536
                        sent = 0
                        while sent < 33 * 1024 * 1024:
                            self.wfile.write(blk)
                            sent += len(blk)
                    except (BrokenPipeError, ConnectionResetError):
                        pass

        with local_http_server(_V171TorrentHttpHandler) as (_srv, _port, base), tempfile.TemporaryDirectory() as tmp:
            seen_sizes: list[int] = []

            def _spy_analyze_torrent(src: str, **kw: Any) -> list[GrabbedItem]:
                raw_b = kw.get("raw_bytes") or b""
                seen_sizes.append(len(raw_b))
                return [GrabbedItem(url=src, filename="parsed.torrent", engine="torrent", status="ready")]

            with (
                patch.object(la_mod, "load_cookie_jar", return_value=None),
                patch.object(la_mod, "_call_analyze_torrent_source", side_effect=_spy_analyze_torrent),
            ):
                # 1. 15 MiB HTTP .torrent (with Content-Length & chunked/unsized) parses as BitTorrent (32 MiB cap!)
                r_sized = la_mod._analyze_url_impl(f"{base}/15m-sized.torrent", deep_page_scan=False)
                self.assertEqual(r_sized[0].engine, "torrent")
                r_unsized = la_mod._analyze_url_impl(f"{base}/15m-unsized.torrent", deep_page_scan=False)
                self.assertEqual(r_unsized[0].engine, "torrent")
                self.assertEqual(seen_sizes, [total_15m_len, total_15m_len])

                # 2. 33 MiB HTTP .torrent (> 32 MiB cap, both Content-Length and unsized stream) is NOT parsed into RAM
                seen_sizes.clear()
                r_33_sized = la_mod._analyze_url_impl(f"{base}/33m-sized.torrent", deep_page_scan=False)
                self.assertEqual(r_33_sized[0].engine, "http")
                r_33_unsized = la_mod._analyze_url_impl(f"{base}/33m-unsized.torrent", deep_page_scan=False)
                self.assertEqual(r_33_unsized[0].engine, "http")
                self.assertEqual(seen_sizes, [])

                # 3. Local .torrent path AND file:// URI (with spaces) <= 32 MiB both resolve & parse cleanly
                local_ok = Path(tmp) / "Ubuntu 26.04 Pack.torrent"
                small_benc = b"d8:announce19:http://t.local/ann4:infod6:lengthi64e4:name5:a.bin12:piece lengthi16384e6:pieces20:" + (b"z" * 20) + b"ee"
                local_ok.write_bytes(small_benc)
                file_uri_ok = local_ok.resolve().as_uri()
                self.assertTrue(la_mod._is_local_torrent_file(str(local_ok)))
                self.assertTrue(la_mod._is_local_torrent_file(file_uri_ok))

                seen_sizes.clear()
                res_local = la_mod._analyze_url_impl(str(local_ok), deep_page_scan=False)
                self.assertEqual(res_local[0].engine, "torrent")
                res_uri = la_mod._analyze_url_impl(file_uri_ok, deep_page_scan=False)
                self.assertEqual(res_uri[0].engine, "torrent")
                self.assertEqual(seen_sizes, [len(small_benc), len(small_benc)])

                # 4. Local .torrent > 32 MiB (raw path & file:// URI) returns clean error GrabbedItem WITHOUT opening/reading
                local_huge = Path(tmp) / "Oversized 33M.torrent"
                with local_huge.open("wb") as fh:
                    fh.seek(la_mod.MAX_TORRENT_ANALYSIS_BYTES)
                    fh.write(b"X")
                huge_uri = local_huge.resolve().as_uri()
                seen_sizes.clear()
                real_path_open = Path.open

                def _forbid_huge_open(self_p: Path, *a: Any, **kw: Any) -> Any:
                    if self_p.name == local_huge.name:
                        raise AssertionError("Oversized local .torrent must be rejected via stat() before open()")
                    return real_path_open(self_p, *a, **kw)

                with patch.object(Path, "open", _forbid_huge_open):
                    err_local = la_mod._analyze_url_impl(str(local_huge), deep_page_scan=False)
                    err_uri = la_mod._analyze_url_impl(huge_uri, deep_page_scan=False)

                self.assertEqual(seen_sizes, [])
                for err_res in (err_local, err_uri):
                    self.assertEqual(len(err_res), 1)
                    self.assertEqual(err_res[0].status, "error")
                    self.assertFalse(err_res[0].selected)
                    self.assertIn("32 MB", err_res[0].error)

    def test_simulated_win32_without_gi_runs_all_bridge_and_capture_guards(self) -> None:
        if os.environ.get("_AETHER_SIM_WIN32_V171") == "1":
            return
        code = (
            "import asyncio, builtins, os, pathlib, shutil, socket, sqlite3, subprocess, sys, tempfile, types, unittest, unittest.mock\n"
            "import httpx, yt_dlp\n"
            "if getattr(shutil, '_winapi', None) is None:\n"
            "    shutil._winapi = types.SimpleNamespace(NeedCurrentDirectoryForExePath=lambda _p: False)\n"
            "os.environ['_AETHER_SIM_WIN32_V171'] = '1'\n"
            "_orig_import = builtins.__import__\n"
            "def _no_gi(name, *a, **kw):\n"
            "    if name == 'gi' or name.startswith('gi.'):\n"
            "        raise ImportError('Simulated Windows without PyGObject')\n"
            "    return _orig_import(name, *a, **kw)\n"
            "builtins.__import__ = _no_gi\n"
            "sys.platform = 'win32'\n"
            "suite = unittest.defaultTestLoader.loadTestsFromName("
            "'tests.test_v171_ui_bridge_capture.V171BridgeAndCaptureTests')\n"
            "res = unittest.TextTestRunner(verbosity=2).run(suite)\n"
            "sys.exit(0 if res.wasSuccessful() else 1)\n"
        )
        proc = subprocess.run(
            [sys.executable, "-X", "tracemalloc=5", "-W", "error::ResourceWarning", "-W", "error::DeprecationWarning", "-c", code],
            cwd=str(REPO_ROOT),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=45,
        )
        self.assertEqual(proc.returncode, 0, f"Simulated win32 run failed:\n{proc.stdout}\n{proc.stderr}")


if __name__ == "__main__":
    unittest.main()
