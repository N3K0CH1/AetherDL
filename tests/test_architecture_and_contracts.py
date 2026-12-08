# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Codebase architecture, AST/symtable hygiene, CSS token WCAG contrast, facade contracts, and Bridge encapsulation tests."""

from __future__ import annotations

import ast
import builtins
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import symtable
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import typing
import unittest
from unittest.mock import MagicMock, patch
import urllib.parse

import aether_dl.archives as archives_mod
import aether_dl.bridge as bridge_mod
from aether_dl.bridge import Bridge
import aether_dl.capture as capture_pkg
import aether_dl.capture.js_loader as js_loader_mod
import aether_dl.capture.policy as cap_policy
import aether_dl.capture.webkit_manager as cap_webkit_mod
from aether_dl.database import Database
import aether_dl.debrid as debrid_mod
import aether_dl.downloader as dl_facade
from aether_dl.engine.chunk_coordinator import ChunkPoolCoordinator
import aether_dl.engine.hooks as engine_hooks
from aether_dl.engine.limiter import SpeedMeter
import aether_dl.fs_io as fs_io_mod
import aether_dl.host_resolvers as hr_facade
from aether_dl.models import AppSettings, DownloadItem
import aether_dl.net_utils as net_mod
import aether_dl.platform_utils as pu_mod
import aether_dl.proxy_manager as pm_mod
from aether_dl.proxy_manager import ProxyManager, RouteSpec
from aether_dl.quotas import QuotaTracker
import aether_dl.resolvers as resolvers_pkg
import aether_dl.resolvers.dispatch as rdisp
import aether_dl.resolvers.filehosters as fh_mod
import aether_dl.torrent_engine as te_facade
import aether_dl.torrents as torrents_pkg
import aether_dl.torrents.aria2 as aria2_mod
import aether_dl.torrents.bencode as bt_bencode
import aether_dl.torrents.discovery as bt_disc
import aether_dl.web_capture as wc_facade
import aether_dl.win_window as ww_mod
from tests.helpers import StubWindow
from tests.ui_bundle import (
    INDEX_HTML_PATH,
    list_ordered_ui_scripts,
    list_ordered_ui_stylesheets,
    load_ui_i18n_translations_dict,
    parse_css_theme_tokens,
    read_ui_app_js,
    read_ui_i18n_js,
)

ROOT = Path(__file__).resolve().parent.parent


def _parse_css_color(value: str) -> tuple[float, float, float, float]:
    v = value.strip()
    if v.startswith("#"):
        h = v[1:]
        if len(h) == 3:
            h = "".join(ch * 2 for ch in h)
        return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16), 1.0)
    m = re.match(r"rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)(?:\s*,\s*([0-9.]+))?\s*\)", v)
    if not m:
        raise ValueError(f"Unsupported CSS color token: {value!r}")
    alpha = float(m.group(4)) if m.group(4) is not None else 1.0
    return (float(m.group(1)), float(m.group(2)), float(m.group(3)), alpha)


def _composite_over(fg: tuple[float, float, float, float], bg: tuple[float, float, float]) -> tuple[float, float, float]:
    r, g, b, a = fg
    return (
        r * a + bg[0] * (1.0 - a),
        g * a + bg[1] * (1.0 - a),
        b * a + bg[2] * (1.0 - a),
    )


def _wcag_contrast(rgb1: tuple[float, float, float], rgb2: tuple[float, float, float]) -> float:
    def _lum(rgb: tuple[float, float, float]) -> float:
        chans = []
        for c in rgb:
            s = max(0.0, min(1.0, c / 255.0))
            chans.append(s / 12.92 if s <= 0.04045 else ((s + 0.055) / 1.055) ** 2.4)
        return 0.2126 * chans[0] + 0.7152 * chans[1] + 0.0722 * chans[2]

    l1, l2 = _lum(rgb1), _lum(rgb2)
    hi, lo = max(l1, l2), min(l1, l2)
    return (hi + 0.05) / (lo + 0.05)


class CodebaseHygieneAndDesignContractsTests(unittest.TestCase):
    """Static AST/symtable guarantees, SPDX headers, real CSS token WCAG contrast, and 12-language i18n parity."""

    def test_module_size_bounds_and_spdx_headers_across_backend_and_frontend(self) -> None:
        py_files = sorted((ROOT / "aether_dl").rglob("*.py"))
        self.assertGreaterEqual(len(py_files), 50)
        for py_file in py_files:
            rel = py_file.relative_to(ROOT).as_posix()
            lines = py_file.read_text(encoding="utf-8").splitlines()
            self.assertLessEqual(len(lines), 3100, f"Backend module {rel} grew to {len(lines)} lines")
            head = "\n".join(lines[:6])
            self.assertIn("SPDX-License-Identifier: GPL-3.0-or-later", head, rel)
            self.assertIn("NOTICE", head, rel)

        for facade_rel, ceiling in (
            ("aether_dl/downloader.py", 400),
            ("aether_dl/torrent_engine.py", 350),
            ("aether_dl/host_resolvers.py", 350),
            ("aether_dl/web_capture.py", 300),
        ):
            line_cnt = len((ROOT / facade_rel).read_text(encoding="utf-8").splitlines())
            self.assertLessEqual(line_cnt, ceiling, f"{facade_rel} should remain a thin facade (got {line_cnt}L)")

        ui_assets = (
            [INDEX_HTML_PATH]
            + sorted((ROOT / "aether_dl" / "ui").rglob("*.js"))
            + sorted((ROOT / "aether_dl" / "ui").rglob("*.css"))
            + sorted((ROOT / "aether_dl" / "capture" / "js").rglob("*.js"))
            + sorted((ROOT / "aether_dl" / "capture" / "js").rglob("*.css"))
        )
        for asset in ui_assets:
            rel = asset.relative_to(ROOT).as_posix()
            lines = asset.read_text(encoding="utf-8").splitlines()
            self.assertLessEqual(len(lines), 2500, f"Frontend asset {rel} grew to {len(lines)} lines")
            self.assertIn("SPDX-License-Identifier: GPL-3.0-or-later", "\n".join(lines[:8]), rel)

    def test_zero_unused_top_level_imports_across_non_facade_python_modules(self) -> None:
        exempt_reexport_modules = {
            "aether_dl/__init__.py",
            "aether_dl/downloader.py",
            "aether_dl/torrent_engine.py",
            "aether_dl/host_resolvers.py",
            "aether_dl/web_capture.py",
            "aether_dl/engine/__init__.py",
            "aether_dl/torrents/__init__.py",
            "aether_dl/resolvers/__init__.py",
            "aether_dl/capture/__init__.py",
            "aether_dl/engine/hooks.py",
            "aether_dl/torrents/hooks.py",
            "aether_dl/capture/hooks.py",
        }
        allowed_patch_targets = {
            ("aether_dl/bridge.py", "webbrowser"),
            ("aether_dl/engine/constants.py", "DEBRID_CDN_HINTS"),
            ("aether_dl/mega_engine.py", "ctypes"),
            ("aether_dl/mega_engine.py", "_WIN_IO_ARGTYPES"),
            ("aether_dl/mega_engine.py", "_WinOverlapped"),
            ("aether_dl/platform_utils.py", "_WinOverlapped"),
            ("aether_dl/torrents/common.py", "_safe_rmtree"),
        }

        unexpected_unused: list[str] = []
        for py_file in sorted((ROOT / "aether_dl").rglob("*.py")):
            rel = py_file.relative_to(ROOT).as_posix()
            if rel in exempt_reexport_modules:
                continue
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=rel)
            used: set[str] = set()
            all_names: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                    used.add(node.id)
                elif isinstance(node, ast.Assign):
                    for t in node.targets:
                        if isinstance(t, ast.Name) and t.id == "__all__" and isinstance(node.value, (ast.List, ast.Tuple)):
                            for elt in node.value.elts:
                                if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                                    all_names.add(elt.value)
                elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                    for tok in node.value.replace("[", " ").replace("]", " ").replace(",", " ").replace("|", " ").split():
                        used.add(tok.split(".")[0])

            for stmt in tree.body:
                if isinstance(stmt, ast.Import):
                    for alias in stmt.names:
                        bound = alias.asname or alias.name.split(".")[0]
                        if bound not in used and bound not in all_names and (rel, bound) not in allowed_patch_targets:
                            unexpected_unused.append(f"{rel}:{stmt.lineno} ({bound})")
                elif isinstance(stmt, ast.ImportFrom) and stmt.module != "__future__":
                    for alias in stmt.names:
                        if alias.name == "*":
                            continue
                        bound = alias.asname or alias.name
                        if bound not in used and bound not in all_names and (rel, bound) not in allowed_patch_targets:
                            unexpected_unused.append(f"{rel}:{stmt.lineno} ({bound})")

        self.assertEqual(unexpected_unused, [], f"Unused top-level imports found: {unexpected_unused}")

    def test_zero_undefined_globals_via_symtable_across_codebase_and_tests(self) -> None:
        builtin_names = set(dir(builtins)) | {
            "__file__",
            "__name__",
            "__package__",
            "__doc__",
            "__spec__",
            "__annotations__",
            "__conditional_annotations__",
        }
        undefined: list[str] = []

        def _check_table(tbl: symtable.SymbolTable, mod_globals: set[str], rel: str) -> None:
            for sym in tbl.get_symbols():
                name = sym.get_name()
                if sym.is_global() and not sym.is_declared_global() and not sym.is_assigned() and not sym.is_imported():
                    if name not in mod_globals and name not in builtin_names:
                        undefined.append(f"{rel} ({tbl.get_name()}): {name}")
            for child in tbl.get_children():
                _check_table(child, mod_globals, rel)

        all_py = sorted((ROOT / "aether_dl").rglob("*.py")) + sorted((ROOT / "tests").rglob("*.py"))
        for py_file in all_py:
            src = py_file.read_text(encoding="utf-8")
            if "import *" in src:
                continue
            rel = py_file.relative_to(ROOT).as_posix()
            top = symtable.symtable(src, rel, "exec")
            mod_globals = {
                s.get_name()
                for s in top.get_symbols()
                if s.is_assigned() or s.is_imported() or s.is_namespace()
            }
            _check_table(top, mod_globals, rel)

        self.assertEqual(undefined, [], f"Undefined globals detected: {undefined}")

    def test_real_css_theme_tokens_satisfy_wcag_21_aa_contrast(self) -> None:
        """Parse actual `--bg-base`, surface, text, and accent tokens from `tokens_shell.css`
        and verify >= 4.5:1 WCAG 2.1 AA contrast in both Dark Obsidian and Light Pearl."""
        themes = parse_css_theme_tokens()
        for theme_name in ("dark", "light"):
            tok = themes[theme_name]
            base_rgba = _parse_css_color(tok["--bg-base"])
            base_rgb = (base_rgba[0], base_rgba[1], base_rgba[2])
            card_bg = _composite_over(_parse_css_color(tok["--glass-card-bg"]), base_rgb)
            dropdown_bg = _composite_over(_parse_css_color(tok["--dropdown-bg"]), base_rgb)

            for text_token in ("--text-primary", "--text-secondary", "--text-muted"):
                fg_on_card = _composite_over(_parse_css_color(tok[text_token]), card_bg)
                ratio_card = _wcag_contrast(fg_on_card, card_bg)
                self.assertGreaterEqual(
                    ratio_card,
                    4.5,
                    f"{theme_name} {text_token} over --glass-card-bg contrast {ratio_card:.2f} < 4.5",
                )
                fg_on_drop = _composite_over(_parse_css_color(tok[text_token]), dropdown_bg)
                ratio_drop = _wcag_contrast(fg_on_drop, dropdown_bg)
                self.assertGreaterEqual(
                    ratio_drop,
                    4.5,
                    f"{theme_name} {text_token} over --dropdown-bg contrast {ratio_drop:.2f} < 4.5",
                )

            for accent_token in ("--accent-cyan", "--accent-amber", "--accent-rose", "--accent-emerald"):
                acc_rgb = _composite_over(_parse_css_color(tok[accent_token]), card_bg)
                ratio_acc = _wcag_contrast(acc_rgb, card_bg)
                self.assertGreaterEqual(
                    ratio_acc,
                    4.5,
                    f"{theme_name} {accent_token} over --glass-card-bg contrast {ratio_acc:.2f} < 4.5",
                )

    def test_authoritative_12_language_i18n_key_and_placeholder_parity(self) -> None:
        """Single authoritative cross-platform check that all 12 locales share identical keys,
        non-empty strings, and `{placeholder}` sets across 550+ strings."""
        trans = load_ui_i18n_translations_dict()
        expected_langs = ("en", "de", "es", "fr", "pt", "it", "ru", "pl", "tr", "ja", "zh", "ko")
        self.assertEqual(tuple(trans.keys()), expected_langs)
        en = trans["en"]
        en_keys = set(en.keys())
        self.assertGreater(len(en_keys), 540)
        ph_re = re.compile(r"\{([a-zA-Z0-9_]+)\}")
        for lang in expected_langs:
            table = trans[lang]
            self.assertEqual(set(table.keys()), en_keys, f"Key mismatch in locale '{lang}'")
            for k, en_val in en.items():
                val = table[k]
                self.assertTrue(isinstance(val, str) and val.strip(), f"Empty string for {lang}.{k}")
                self.assertEqual(
                    set(ph_re.findall(val)),
                    set(ph_re.findall(en_val)),
                    f"Placeholder mismatch in {lang}.{k}",
                )

    def test_capture_assets_meipass_resolution_and_jsc_probe_behavior(self) -> None:
        for name in (
            "cmp_hide.css",
            "cmp_auto_reject.js",
            "anti_overlay_guard.js",
            "flow_assistant_probe.js",
            "hidden_probe.js",
            "webview2_shim.js",
        ):
            loaded = js_loader_mod.load_capture_asset(name)
            self.assertTrue(loaded.strip(), name)
            self.assertNotIn("/* __AETHER_CAP_PRELUDE__ */", loaded, name)

        with tempfile.TemporaryDirectory() as tmp:
            mei = Path(tmp) / "_MEI_CAP"
            cap_js = mei / "aether_dl" / "capture" / "js"
            cap_js.mkdir(parents=True)
            (cap_js / "probe_test.js").write_text("(() => 42)();", encoding="utf-8")
            js_loader_mod.load_capture_asset.cache_clear()
            try:
                with patch.object(js_loader_mod.sys, "_MEIPASS", str(mei), create=True):
                    self.assertEqual(js_loader_mod.load_capture_asset("probe_test.js"), "(() => 42)();")
            finally:
                js_loader_mod.load_capture_asset.cache_clear()

        try:
            import gi

            gi.require_version("JavaScriptCore", "6.0")
            from gi.repository import JavaScriptCore as JSC
        except Exception:
            return

        ctx = JSC.Context.new()
        ctx.evaluate(
            """
            globalThis.window = globalThis;
            window.location = { hostname: "files.example.co.uk", href: "https://files.example.co.uk/dl/1" };
            window.getComputedStyle = (el) => ({
              display: el._hidden ? "none" : "block",
              visibility: "visible",
              opacity: "1",
            });
            const hiddenLoginPw = {
              nodeType: 1, tagName: "INPUT", type: "password", _hidden: true,
              parentElement: null, hasAttribute: () => false, getAttribute: () => "",
            };
            const crossSiteCoUkAd = {
              nodeType: 1, tagName: "A", id: "download-btn", innerText: "Download", className: "",
              disabled: false, _hidden: false, parentElement: null,
              hasAttribute: () => false,
              getAttribute: (k) => k === "href" ? "https://tracker.other.co.uk/download.exe" : "",
              click: () => { window.__clickedBad = true; },
            };
            const legitSameSiteBtn = {
              nodeType: 1, tagName: "A", id: "downloadButton", innerText: "Download", className: "",
              disabled: false, _hidden: false, parentElement: null,
              hasAttribute: () => false,
              getAttribute: (k) => k === "href" ? "https://cdn.example.co.uk/archive.zip" : "",
              click: () => { window.__clickedGood = true; },
            };
            globalThis.document = {
              title: "Download archive.zip",
              body: { innerText: "Click download below to start." },
              querySelectorAll: (sel) => {
                if (sel.includes('input[type="password"]')) return [hiddenLoginPw];
                if (sel === "img" || sel.includes('img[src*="captcha"')) return [];
                if (sel === "input") return [hiddenLoginPw];
                if (sel.includes("#download-btn")) return [crossSiteCoUkAd, legitSameSiteBtn];
                return [];
              },
            };
            """,
            -1,
        )
        parsed = json.loads(ctx.evaluate(wc_facade.HIDDEN_PROBE_JS, -1).to_string())
        self.assertEqual(parsed["state"], "clicked")
        self.assertFalse(ctx.evaluate("Boolean(window.__clickedBad)", -1).to_boolean())
        self.assertTrue(ctx.evaluate("Boolean(window.__clickedGood)", -1).to_boolean())

        ui_js = read_ui_i18n_js() + "\n;\n" + read_ui_app_js()
        res_syn, exc_syn = ctx.check_syntax(ui_js, -1, JSC.CheckSyntaxMode.SCRIPT, "ui_bundle.js", 1)
        self.assertEqual(int(res_syn), 0, f"UI bundle syntax check failed: {exc_syn}")


class BridgeRegistryAndEncapsulationTests(unittest.TestCase):
    """Verify Bridge O(1) table-driven RPC dispatch, MRO override support, and zero private DownloadManager reach-ins."""

    def test_bridge_rpc_registry_mro_dispatch_and_zero_private_downloader_reach_ins(self) -> None:
        self.assertGreaterEqual(len(bridge_mod._RPC_ACTIONS), 55)
        for required_action in (
            "init",
            "grab_links",
            "grabber_start_selected",
            "download_pause",
            "download_resume",
            "download_redownload",
            "open_folder",
            "update_settings",
            "proxy_list",
            "get_legal_doc",
        ):
            self.assertIn(required_action, bridge_mod._RPC_ACTIONS)
            self.assertTrue(callable(bridge_mod._RPC_ACTIONS[required_action]))

        tree = ast.parse((ROOT / "aether_dl" / "bridge.py").read_text(encoding="utf-8"), filename="aether_dl/bridge.py")
        forbidden_downloader_privates = [
            f"line {node.lineno}: downloader.{node.attr}"
            for node in ast.walk(tree)
            if isinstance(node, ast.Attribute)
            and node.attr.startswith("_")
            and isinstance(node.value, ast.Attribute)
            and node.value.attr == "downloader"
        ]
        self.assertEqual(forbidden_downloader_privates, [])

        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "br.db")
            bridge = Bridge(StubWindow(), db, MagicMock(), AppSettings(download_dir=tmp))  # type: ignore[arg-type]
            try:
                with patch.object(bridge, "_rpc_proxy_list", return_value={"patched": True}):
                    self.assertEqual(bridge._execute_action("proxy_list", {}), {"patched": True})
            finally:
                bridge.shutdown()
                db.close()

    def test_download_manager_public_thread_safe_query_methods_and_unknown_rpc_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "arch.db")
            mgr = None
            bridge = None
            try:
                cfg = AppSettings(download_dir=tmp)
                mgr = dl_facade.DownloadManager(db, cfg)
                bridge = Bridge(StubWindow(), db, mgr, cfg)  # type: ignore[arg-type]
                with self.assertRaises(ValueError):
                    bridge._execute_action("nonexistent_rpc_action_xyz", {})

                target_file = Path(tmp) / "sample.bin"
                target_file.write_bytes(b"hello")
                item = DownloadItem(
                    id="dl-pub-1",
                    url="https://cdn.example.com/sample.bin",
                    filename="sample.bin",
                    save_dir=tmp,
                    status="completed",
                )
                with mgr._lock:
                    mgr._items[item.id] = item

                snap = mgr.get_item_dict("dl-pub-1")
                self.assertIsNotNone(snap)
                assert snap is not None
                self.assertEqual(snap["filename"], "sample.bin")
                self.assertIsNone(mgr.get_item_dict(""))
                self.assertIsNone(mgr.get_item_dict("missing-id"))

                found_by_path = mgr.find_item_dict_by_id_or_path(raw_path=str(target_file))
                self.assertIsNotNone(found_by_path)
                assert found_by_path is not None
                self.assertEqual(found_by_path["id"], "dl-pub-1")
                self.assertEqual(mgr.get_redownload_source("dl-pub-1")["url"], "https://cdn.example.com/sample.bin")

                ih = "a" * 40
                for tid, st in (("tor-done", "completed"), ("tor-active", "downloading")):
                    ti = DownloadItem(
                        id=tid,
                        url=f"magnet:?xt=urn:btih:{ih}&dn=Ubuntu",
                        filename="Ubuntu.iso",
                        save_dir=tmp,
                        engine="torrent",
                        status=st,
                    )
                    with mgr._lock:
                        mgr._items[ti.id] = ti
                with self.assertRaises(RuntimeError):
                    mgr.get_redownload_source("tor-done")

                self.assertTrue(
                    mgr.record_capture_cooldown(
                        "dl-pub-1",
                        host_key="example.com",
                        quota_reset_at=12345.0,
                        error="Wait 5m",
                    )
                )
                updated = mgr.get_item_dict("dl-pub-1")
                assert updated is not None
                self.assertEqual((updated["host_key"], updated["quota_reset_at"], updated["error"]), ("example.com", 12345.0, "Wait 5m"))
            finally:
                if bridge is not None:
                    bridge.shutdown()
                if mgr is not None:
                    mgr.shutdown()
                db.close()


class EngineFacadeAndCrossModuleContractTests(unittest.TestCase):
    """Test ChunkPoolCoordinator, signature dispatch, facade hooks, 3-way sync, proxy endpoint fallback, and WebView2 server."""

    def test_chunk_pool_coordinator_protects_in_flight_pwrite_against_bisection_and_records_speed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            part = Path(tmp) / "payload.part"
            fd = os.open(str(part), os.O_CREAT | os.O_RDWR, 0o644)
            try:
                chunks = [{"id": 0, "start": 0, "end": 4 * 1024 * 1024 - 1, "current": 0}]
                coord = ChunkPoolCoordinator(chunks, min_split_bytes=512 * 1024, max_total_chunks=8)
                io_lock = threading.Lock()
                meter = SpeedMeter()
                bisect_attempted_during_write: list[int | None] = []
                real_pwrite = fs_io_mod._pwrite_all

                def _intercept_pwrite(fd_arg: int, data: bytes, offset: int, *, fallback_lock: threading.Lock) -> None:
                    with coord.lock:
                        self.assertEqual(coord.in_flight_end.get(0), offset + len(data))
                        bisect_attempted_during_write.append(coord.bisect_largest_locked())
                    real_pwrite(fd_arg, data, offset, fallback_lock=fallback_lock)

                buf = bytearray(b"A" * (1024 * 1024))
                with patch("aether_dl.engine.chunk_coordinator._pwrite_all", side_effect=_intercept_pwrite):
                    new_pos, cur_end, finished = coord.flush_coalesced_buffer(
                        fd, 0, 0, buf, io_fallback_lock=io_lock, meter=meter
                    )

                self.assertEqual(len(buf), 0)
                self.assertEqual(new_pos, 1024 * 1024)
                self.assertEqual(bisect_attempted_during_write, [1])
                self.assertGreaterEqual(chunks[0]["end"], 1024 * 1024 - 1)
                self.assertEqual(chunks[1]["start"], chunks[0]["end"] + 1)
                self.assertEqual(chunks[1]["end"], 4 * 1024 * 1024 - 1)
                self.assertFalse(finished)
                self.assertEqual(coord.in_flight_end, {})
                self.assertEqual(coord.remaining_bytes_for(0, new_pos), (cur_end - new_pos) + 1)
            finally:
                os.close(fd)

    def test_callable_accepts_kwarg_inspects_signatures_without_swallowing_internal_typeerror(self) -> None:
        def _narrow_fn(url: str, *, cookie_jar: object = None, proxy_url: str | None = None) -> str:
            return url

        def _var_kw_fn(url: str, **kwargs: object) -> str:
            return url

        def _buggy_fn(
            url: str,
            *,
            cookie_jar: object = None,
            proxy_url: str | None = None,
            local_address: str | None = None,
        ) -> str:
            raise TypeError("genuine internal bug inside resolver")

        self.assertTrue(net_mod.callable_accepts_kwarg(_narrow_fn, "proxy_url"))
        self.assertFalse(net_mod.callable_accepts_kwarg(_narrow_fn, "local_address"))
        self.assertTrue(net_mod.callable_accepts_kwarg(_var_kw_fn, "local_address"))
        self.assertTrue(net_mod.callable_accepts_kwarg(_buggy_fn, "local_address"))

        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "sig.db")
            mgr = dl_facade.DownloadManager(db, AppSettings(download_dir=tmp))
            try:
                with patch.object(dl_facade, "resolve_file_host", side_effect=_buggy_fn):
                    with self.assertRaisesRegex(TypeError, "genuine internal bug"):
                        mgr._call_resolve_file_host(
                            "https://example.com/file.zip", cookie_jar=None, proxy_url=None, local_address="0.0.0.0"
                        )
                with patch.object(dl_facade, "resolve_file_host", side_effect=_narrow_fn):
                    self.assertEqual(
                        mgr._call_resolve_file_host(
                            "https://example.com/file.zip", cookie_jar=None, proxy_url=None, local_address="0.0.0.0"
                        ),
                        "https://example.com/file.zip",
                    )
            finally:
                mgr.shutdown()
                db.close()

    def test_dual_patchable_facades_value_constants_and_three_way_cache_sync(self) -> None:
        def sentinel() -> str:
            return "/custom/7zz-from-facade"

        def sub_sentinel() -> str:
            return "/custom/7zz-from-subpackage"

        with patch.object(dl_facade, "find_7z", sentinel):
            self.assertIs(archives_mod._dl_attr("find_7z", archives_mod.find_7z, archives_mod._ORIG_FIND_7Z), sentinel)
        with patch.object(archives_mod, "find_7z", sub_sentinel):
            self.assertIs(archives_mod._dl_attr("find_7z", archives_mod.find_7z, archives_mod._ORIG_FIND_7Z), sub_sentinel)

        self.assertIs(wc_facade.CaptureSessionManager, capture_pkg.CaptureSessionManager)
        self.assertIs(cap_webkit_mod.CaptureSessionManager, capture_pkg.CaptureSessionManager)
        self.assertIs(te_facade.create_torrent_backend, torrents_pkg.create_torrent_backend)
        self.assertIs(hr_facade.resolve_file_host, resolvers_pkg.resolve_file_host)

        # Non-interned primitive int equality & subpackage __init__ constant patching
        non_interned_same = int("8192") * int("4096")
        self.assertFalse(fs_io_mod._is_attr_overridden(non_interned_same, 8192 * 4096))
        self.assertTrue(fs_io_mod._is_attr_overridden(16 * 1024 * 1024, 8192 * 4096))
        with patch.object(torrents_pkg, "MAX_MAGNET_TORRENT_BYTES", 123456):
            val = fs_io_mod._resolve_facade_attr(
                "aether_dl.torrent_engine", "MAX_MAGNET_TORRENT_BYTES", 33554432, 33554432, "aether_dl.torrents.common"
            )
            self.assertEqual(val, 123456)

        with patch.object(fs_io_mod, "_O_BINARY", 0x8000):
            self.assertEqual(engine_hooks._get_o_binary(), 0x8000)
        with patch.object(dl_facade, "_O_BINARY", 0x4000):
            self.assertEqual(engine_hooks._get_o_binary(), 0x4000)
        with patch.object(pu_mod, "find_7z", sentinel):
            self.assertIs(
                archives_mod._dl_attr("find_7z", archives_mod.find_7z, archives_mod._ORIG_FIND_7Z, "aether_dl.platform_utils"),
                sentinel,
            )
        with patch.object(bt_disc, "_find_binary", return_value="/canonical/aria2c"):
            self.assertEqual(aria2_mod._find_binary("aria2c"), "/canonical/aria2c")
        with patch.object(te_facade, "_find_binary", return_value="/facade/aria2c"):
            self.assertEqual(aria2_mod._find_binary("aria2c"), "/facade/aria2c")

        fake_httpx = SimpleNamespace(Client=MagicMock(return_value="mock-httpx-client"))
        with patch.object(te_facade, "httpx", fake_httpx):
            self.assertEqual(
                bt_bencode._make_torrent_http_client(target_url="https://itorrents.org/torrent/AA.torrent"),
                "mock-httpx-client",
            )
        fake_pd_items = [SimpleNamespace(filename="patched_pd.bin", status="ready", can_open_browser=False)]
        with patch.object(hr_facade, "_resolve_pixeldrain", return_value=fake_pd_items):
            self.assertEqual(hr_facade.resolve_file_host("https://pixeldrain.com/u/abc123"), fake_pd_items)
        with patch.object(fh_mod, "_resolve_pixeldrain", return_value=fake_pd_items):
            self.assertEqual(hr_facade.resolve_file_host("https://pixeldrain.com/u/abc123"), fake_pd_items)

        # Fresh-import & 3-way sync for _LIBTORRENT_IMPORT_FAILED and GoFile token caches
        fresh_check = subprocess.run(
            [
                sys.executable,
                "-B",
                "-c",
                "import aether_dl.torrents as t, aether_dl.torrent_engine as te; "
                "assert hasattr(t, '_LIBTORRENT_IMPORT_FAILED') and hasattr(te, '_LIBTORRENT_IMPORT_FAILED')",
            ],
            cwd=str(ROOT),
            stdin=subprocess.DEVNULL,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(fresh_check.returncode, 0, fresh_check.stderr)

        orig_lt_flag = bt_disc._LIBTORRENT_IMPORT_FAILED
        try:
            bt_disc._sync_libtorrent_import_failed(True)
            self.assertTrue(bt_disc._LIBTORRENT_IMPORT_FAILED and torrents_pkg._LIBTORRENT_IMPORT_FAILED and te_facade._LIBTORRENT_IMPORT_FAILED)
            te_facade._LIBTORRENT_IMPORT_FAILED = False
            self.assertFalse(bt_disc._read_libtorrent_import_failed())
            bt_disc._sync_libtorrent_import_failed(True)
            torrents_pkg._LIBTORRENT_IMPORT_FAILED = False
            self.assertFalse(bt_disc._read_libtorrent_import_failed())
        finally:
            bt_disc._sync_libtorrent_import_failed(orig_lt_flag)

        orig_gf = fh_mod._GOFILE_TOKEN_CACHE
        try:
            fh_mod._sync_gofile_cache_attr("_GOFILE_TOKEN_CACHE", (999.0, "tok_abc"))
            self.assertEqual(hr_facade._GOFILE_TOKEN_CACHE, (999.0, "tok_abc"))
            self.assertEqual(resolvers_pkg._GOFILE_TOKEN_CACHE, (999.0, "tok_abc"))
            fh_mod._GOFILE_TOKEN_CACHE = (0.0, "")
            self.assertEqual(fh_mod._read_gofile_cache_attr("_GOFILE_TOKEN_CACHE", fh_mod._GOFILE_TOKEN_CACHE), (0.0, ""))
            self.assertEqual(hr_facade._GOFILE_TOKEN_CACHE, (0.0, ""))
        finally:
            fh_mod._sync_gofile_cache_attr("_GOFILE_TOKEN_CACHE", orig_gf)

    def test_proxy_endpoint_fallback_bridge_mock_guards_and_debrid_redaction(self) -> None:
        self.assertIsInstance(typing.get_type_hints(dl_facade.DownloadManager._try_safe_reconnect), dict)
        self.assertIsInstance(typing.get_type_hints(dl_facade.DownloadManager.register_webkit_download), dict)
        self.assertIsInstance(typing.get_type_hints(dl_facade.DownloadManager._download_http), dict)
        self.assertIsInstance(typing.get_type_hints(dl_facade.DownloadManager._run_single_stream_http), dict)
        self.assertIsInstance(typing.get_type_hints(wc_facade.ChromiumCaptureManager._terminate_proc), dict)
        self.assertIsInstance(typing.get_type_hints(wc_facade.ChromiumCaptureManager._on_ws_disconnect), dict)

        self.assertEqual(debrid_mod._redact_secret("token RED failed", "RED"), "token [REDACTED] failed")
        self.assertEqual(
            debrid_mod._redact_secret("GET https://api.example/x?k=secret%25&v=1", "secret%"),
            "GET https://api.example/x?k=[REDACTED]&v=1",
        )
        self.assertEqual(debrid_mod._redact_secret("token %52%45%44 failed", "%52%45%44"), "token [REDACTED] failed")
        self.assertEqual(
            net_mod.redact_proxy_error("err http://u:RED@1.2.3.4:8080", "http://u:RED@1.2.3.4:8080"),
            "err http://[REDACTED]@1.2.3.4:8080",
        )
        self.assertEqual(
            pm_mod.redact_proxy_secrets("err http://u:ACT@1.2.3.4:8080 with ACT", ["ACT"]),
            "err http://[REDACTED]@1.2.3.4:8080 with [REDACTED]",
        )
        scrubbed = debrid_mod._redact_secret(
            "Proxy connect error via socks5://alice:Sup3rS3cret!@10.0.0.2:1080 with token myApiKey123",
            "myApiKey123",
            proxy_url="socks5://alice:Sup3rS3cret%21@10.0.0.2:1080",
        )
        self.assertNotIn("myApiKey123", scrubbed)
        self.assertNotIn("Sup3rS3cret", scrubbed)

        debrid_mod.invalidate_domain_cache()
        fake_resp = SimpleNamespace(status_code=200, json=MagicMock(side_effect=ValueError("Not JSON")))
        fake_client = MagicMock()
        fake_client.__enter__.return_value = fake_client
        fake_client.get.return_value = fake_resp
        with patch.object(debrid_mod, "_make_debrid_client", return_value=fake_client):
            self.assertEqual(debrid_mod.get_provider_domains("realdebrid"), frozenset())
        debrid_mod.invalidate_domain_cache()

        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "pm_guard.db")
            pm: ProxyManager | None = None
            bridge: Bridge | None = None
            try:
                pm = ProxyManager(db, QuotaTracker(db))
                route = RouteSpec(
                    route_id="proxy:p1",
                    label="HTTP Auth Proxy",
                    proxy_url="http://alice:s3cr3t@127.0.0.1:8888",
                    redacted_url="http://[REDACTED]@127.0.0.1:8888",
                    is_direct=False,
                )
                self.assertEqual(pm.ensure_chromium_proxy_endpoint(route), ("http://127.0.0.1:8888", "alice", "s3cr3t"))

                dl_dir = Path(tmp) / "Downloads"
                dl_dir.mkdir()
                bridge = Bridge(StubWindow(), db, MagicMock(name="dl/mock"), AppSettings(download_dir=str(dl_dir)))  # type: ignore[arg-type]
                with patch.object(bridge_mod, "open_path", return_value=True) as open_mock:
                    self.assertEqual(bridge._execute_action("open_folder", {}), {"ok": True})
                    open_mock.assert_called_once_with(dl_dir)
                self.assertEqual([p.name for p in Path(tmp).iterdir() if p.name.startswith("<MagicMock")], [])
                with self.assertRaises(FileNotFoundError):
                    bridge._execute_action("open_file", {"id": "nonexistent"})
                with self.assertRaises(ValueError):
                    bridge._execute_action("download_redownload", {"id": "nonexistent"})
            finally:
                if bridge is not None:
                    bridge.shutdown()
                if pm is not None:
                    pm.shutdown()
                db.close()

    def test_windows_localhost_server_serves_modular_ui_assets_and_isolates_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            inst_file = Path(tmp) / "instance.json"
            srv = ww_mod._LocalHostBridgeServer(on_handoff=lambda _a: None, instance_path=inst_file)
            srv.start()
            try:
                def _get(rel_from_index: str) -> tuple[int, str, bytes]:
                    url = urllib.parse.urljoin(srv.ui_url, rel_from_index)
                    parsed = urllib.parse.urlsplit(url)
                    conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=3.0)
                    try:
                        conn.request("GET", parsed.path)
                        resp = conn.getresponse()
                        return resp.status, str(resp.getheader("Content-Type") or ""), resp.read()
                    finally:
                        conn.close()

                st_idx, ct_idx, body_idx = _get("index.html")
                self.assertEqual(st_idx, 200)
                self.assertIn("text/html", ct_idx)
                self.assertIn(b"window.webkit.messageHandlers.aether", body_idx)

                ui_dir = ROOT / "aether_dl" / "ui"
                for css_path in list_ordered_ui_stylesheets():
                    rel = css_path.relative_to(ui_dir).as_posix()
                    st, ct, body = _get(rel)
                    self.assertEqual(st, 200, rel)
                    self.assertIn("text/css", ct, rel)
                    self.assertGreater(len(body), 50, rel)

                for js_path in list_ordered_ui_scripts():
                    rel = js_path.relative_to(ui_dir).as_posix()
                    st, ct, body = _get(rel)
                    self.assertEqual(st, 200, rel)
                    self.assertIn("javascript", ct, rel)
                    self.assertGreater(len(body), 50, rel)
            finally:
                srv.stop()

            isolated_root = Path(tmp) / "empty_bundle"
            isolated_root.mkdir()
            srv_iso = ww_mod._LocalHostBridgeServer(
                on_handoff=lambda _a: None, ui_root=isolated_root, instance_path=Path(tmp) / "iso_instance.json"
            )
            srv_iso.start()
            try:
                parsed_iso = urllib.parse.urlsplit(srv_iso.ui_url)
                conn_iso = http.client.HTTPConnection("127.0.0.1", srv_iso.port, timeout=3.0)
                try:
                    conn_iso.request("GET", parsed_iso.path)
                    resp_iso = conn_iso.getresponse()
                    resp_iso.read()
                    self.assertEqual(resp_iso.status, 404)
                finally:
                    conn_iso.close()
            finally:
                srv_iso.stop()

    def test_optional_c_ext_fallback_process_kill_non_leader_and_windows_registry_cache(self) -> None:
        code = (
            "import builtins\n"
            "real_import = builtins.__import__\n"
            "def _faulty_import(name, globals=None, *a, **kw):\n"
            "    if name in ('py7zr', 'zstandard') and isinstance(globals, dict) and globals.get('__name__') == 'aether_dl.archives':\n"
            "        raise AttributeError(\"module 'ctypes' has no attribute 'WinDLL'\")\n"
            "    return real_import(name, globals, *a, **kw)\n"
            "builtins.__import__ = _faulty_import\n"
            "import aether_dl.archives as ar\n"
            "assert ar.py7zr is None and ar.zstandard is None\n"
        )
        proc = subprocess.run(
            [sys.executable, "-B", "-c", code],
            cwd=str(ROOT),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)

        if os.name != "nt":
            child = subprocess.Popen(
                [sys.executable, "-B", "-c", "import time; time.sleep(30)"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            t0 = time.monotonic()
            try:
                pu_mod.terminate_process_tree(child, timeout=0.3)
                self.assertIsNotNone(child.poll())
                self.assertLess(time.monotonic() - t0, 1.5)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=1.0)

        with patch.object(pu_mod, "find_binary", return_value="/patched/aria2c"):
            self.assertEqual(bt_disc._find_binary("aria2c"), "/patched/aria2c")

        def _custom_rfh(*_a: object, **_kw: object) -> list[object]:
            return []

        with patch.object(rdisp, "resolve_file_host", _custom_rfh):
            self.assertIs(engine_hooks.get_resolve_file_host_fn(), _custom_rfh)

        def _narrow_probe(url: str, extra_headers: object = None, user_agent: str = "") -> dict[str, object]:
            return {"resolved_url": url, "status_code": 200}

        with patch.object(wc_facade, "probe_http", side_effect=_narrow_probe):
            self.assertEqual(
                cap_policy._probe_with_optional_proxy("https://example.com/a.zip", proxy_url="http://127.0.0.1:8080")["status_code"],
                200,
            )

        with tempfile.TemporaryDirectory() as tmp:
            no_ext = Path(tmp) / "7z"
            no_ext.write_text("not a win32 PE", encoding="utf-8")
            no_ext.chmod(0o755)
            exe_f = Path(tmp) / "7z.exe"
            exe_f.write_bytes(b"MZ")
            self.assertFalse(pu_mod._is_executable_file(no_ext, windows=True))
            self.assertTrue(pu_mod._is_executable_file(exe_f, windows=True))

        pu_mod._WIN_REG_TOOLS_CACHE = None
        try:
            with tempfile.TemporaryDirectory() as td:
                d1, d2, d3 = Path(td) / "WinRAR_Reg", Path(td) / "Reg7Zip", Path(td) / "Patched7Zip"
                for d in (d1, d2, d3):
                    d.mkdir()

                class _RegCtx:
                    def __init__(self, sk: str) -> None:
                        self.sk = sk

                    def __enter__(self) -> str:
                        return self.sk

                    def __exit__(self, *_a: object) -> None:
                        pass

                def _call_ephemeral_winreg(subkey_tok: str, ret_dir: str) -> list[Path]:
                    w = SimpleNamespace(
                        HKEY_LOCAL_MACHINE=1,
                        HKEY_CURRENT_USER=2,
                        KEY_READ=0x20019,
                        KEY_WOW64_64KEY=0x100,
                        KEY_WOW64_32KEY=0x200,
                        OpenKey=lambda _h, sk, _r=0, _a=0: (
                            _RegCtx(sk) if subkey_tok in sk else (_ for _ in ()).throw(OSError())
                        ),
                        QueryValueEx=lambda _k, vn: (
                            (ret_dir, 1) if vn == "Path" else (_ for _ in ()).throw(OSError())
                        ),
                    )
                    with patch.object(pu_mod, "_on_windows", return_value=True), patch.dict(sys.modules, {"winreg": w}):
                        return pu_mod._windows_registry_tool_dirs()

                self.assertIn(d1, _call_ephemeral_winreg("WinRAR.exe", f"{d1};"))
                r2 = _call_ephemeral_winreg("7-Zip", str(d2))
                self.assertIn(d2, r2)
                self.assertNotIn(d1, r2)

                persistent_w = SimpleNamespace(
                    HKEY_LOCAL_MACHINE=1,
                    HKEY_CURRENT_USER=2,
                    KEY_READ=0x20019,
                    KEY_WOW64_64KEY=0x100,
                    KEY_WOW64_32KEY=0x200,
                    OpenKey=lambda _h, sk, _r=0, _a=0: (
                        _RegCtx(sk) if "7-Zip" in sk else (_ for _ in ()).throw(OSError())
                    ),
                    QueryValueEx=lambda _k, vn: (
                        (str(d2), 1) if vn == "Path" else (_ for _ in ()).throw(OSError())
                    ),
                )
                with patch.object(pu_mod, "_on_windows", return_value=True), patch.dict(sys.modules, {"winreg": persistent_w}):
                    self.assertIn(d2, pu_mod._windows_registry_tool_dirs())
                    with patch.object(
                        persistent_w,
                        "QueryValueEx",
                        lambda _k, vn: (str(d3), 1) if vn == "Path" else (_ for _ in ()).throw(OSError()),
                    ):
                        self.assertIn(d3, pu_mod._windows_registry_tool_dirs())
        finally:
            pu_mod._WIN_REG_TOOLS_CACHE = None


if __name__ == "__main__":
    unittest.main()
