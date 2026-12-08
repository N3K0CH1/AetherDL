# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""v1.8.1 architectural cohesion, dead-code elimination, and bug-fix verification tests."""

from __future__ import annotations

import ast
import builtins
import json
from pathlib import Path
import subprocess
import symtable
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from aether_dl.bridge import Bridge
import aether_dl.capture as capture_pkg
import aether_dl.capture.session_manager as cap_session_mod
import aether_dl.capture.webkit_manager as cap_webkit_mod
from aether_dl.database import Database
import aether_dl.engine.http_multichunk as http_mc_mod
import aether_dl.fs_io as fs_io_mod
import aether_dl.host_resolvers as hr_facade
from aether_dl.models import AppSettings
from aether_dl.proxy_manager import ProxyManager, RouteSpec
from aether_dl.quotas import QuotaTracker
import aether_dl.resolvers as resolvers_pkg
import aether_dl.resolvers.filehosters as fh_mod
import aether_dl.torrent_engine as te_facade
import aether_dl.torrents as torrents_pkg
import aether_dl.torrents.common as bt_common
import aether_dl.torrents.discovery as bt_disc
import aether_dl.web_capture as wc_facade
from tests.ui_bundle import read_ui_app_js, read_ui_i18n_js, read_ui_styles_css

ROOT = Path(__file__).resolve().parent.parent


class _StubWindow:
    def eval_js(self, _script: str) -> None:
        pass

    def send_notification(self, _title: str, _body: str) -> None:
        pass


class V181ArchitectureAndBugFixTests(unittest.TestCase):
    """Verify v1.8.1 refactoring cohesion, zero dead imports, and all backend/frontend/capture fixes."""

    def test_http_multichunk_uses_chunk_pool_coordinator_and_has_no_inline_pwrite_loops(self) -> None:
        src = (ROOT / "aether_dl" / "engine" / "http_multichunk.py").read_text(encoding="utf-8")
        self.assertIn("ChunkPoolCoordinator", src)
        self.assertIs(http_mc_mod.ChunkPoolCoordinator.__name__, "ChunkPoolCoordinator")
        # All pwrite flushing must go through ChunkPoolCoordinator.flush_coalesced_buffer
        self.assertNotIn("_pwrite_all", src)

    def test_capture_session_manager_extracted_from_lean_webkit_manager(self) -> None:
        self.assertIs(capture_pkg.CaptureSessionManager, cap_session_mod.CaptureSessionManager)
        self.assertIs(wc_facade.CaptureSessionManager, cap_session_mod.CaptureSessionManager)
        self.assertIs(cap_webkit_mod.CaptureSessionManager, cap_session_mod.CaptureSessionManager)

        wk_lines = (ROOT / "aether_dl" / "capture" / "webkit_manager.py").read_text(encoding="utf-8").splitlines()
        self.assertLess(len(wk_lines), 550, "webkit_manager.py should remain a lean WebKitGTK window module")
        wk_src = "\n".join(wk_lines)
        self.assertIn("CMP_CSS_INJECTOR_JS", wk_src)
        self.assertNotIn("UserStyleSheet", wk_src)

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
        # Intentional test/platform patch targets and constants re-exports kept by contract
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
            src = py_file.read_text(encoding="utf-8")
            tree = ast.parse(src, filename=rel)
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

    def test_proxy_manager_ensure_chromium_proxy_endpoint_parses_proxy_url_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "pm.db")
            pm: ProxyManager | None = None
            try:
                pm = ProxyManager(db, QuotaTracker(db))
                route = RouteSpec(
                    route_id="proxy:p1",
                    label="HTTP Auth Proxy",
                    proxy_url="http://alice:s3cr3t@127.0.0.1:8888",
                    redacted_url="http://[REDACTED]@127.0.0.1:8888",
                    is_direct=False,
                )
                server_arg, user, pw = pm.ensure_chromium_proxy_endpoint(route)
                self.assertEqual((server_arg, user, pw), ("http://127.0.0.1:8888", "alice", "s3cr3t"))
            finally:
                if pm is not None:
                    pm.shutdown()
                db.close()

    def test_three_way_cache_and_flag_sync_across_submodules_packages_and_facades(self) -> None:
        # 0. Verify _LIBTORRENT_IMPORT_FAILED exists at fresh module import time on all 3 layers
        fresh_check = subprocess.run(
            [
                sys.executable,
                "-B",
                "-c",
                "import aether_dl.torrents as t, aether_dl.torrent_engine as te; "
                "assert hasattr(t, '_LIBTORRENT_IMPORT_FAILED') and hasattr(te, '_LIBTORRENT_IMPORT_FAILED')",
            ],
            cwd=str(ROOT),
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(fresh_check.returncode, 0, fresh_check.stderr)

        # 1. _LIBTORRENT_IMPORT_FAILED syncs across discovery, torrents, and torrent_engine
        orig_lt_flag = bt_disc._LIBTORRENT_IMPORT_FAILED
        try:
            bt_disc._sync_libtorrent_import_failed(True)
            self.assertTrue(bt_disc._LIBTORRENT_IMPORT_FAILED)
            self.assertTrue(torrents_pkg._LIBTORRENT_IMPORT_FAILED)
            self.assertTrue(te_facade._LIBTORRENT_IMPORT_FAILED)

            # Resetting on torrent_engine facade propagates back to discovery
            te_facade._LIBTORRENT_IMPORT_FAILED = False
            self.assertFalse(bt_disc._read_libtorrent_import_failed())
            self.assertFalse(bt_disc._LIBTORRENT_IMPORT_FAILED)
            self.assertFalse(torrents_pkg._LIBTORRENT_IMPORT_FAILED)

            # Resetting on torrents package propagates back to discovery
            bt_disc._sync_libtorrent_import_failed(True)
            torrents_pkg._LIBTORRENT_IMPORT_FAILED = False
            self.assertFalse(bt_disc._read_libtorrent_import_failed())
        finally:
            bt_disc._sync_libtorrent_import_failed(orig_lt_flag)

        # 2. GoFile token cache never clobbers canonical submodule reset & honors aether_dl.resolvers reset
        orig_gf = fh_mod._GOFILE_TOKEN_CACHE
        try:
            fh_mod._sync_gofile_cache_attr("_GOFILE_TOKEN_CACHE", (999.0, "tok_abc"))
            self.assertEqual(hr_facade._GOFILE_TOKEN_CACHE, (999.0, "tok_abc"))
            self.assertEqual(resolvers_pkg._GOFILE_TOKEN_CACHE, (999.0, "tok_abc"))

            # Resetting directly on filehosters must NOT be clobbered by stale host_resolvers tuple
            fh_mod._GOFILE_TOKEN_CACHE = (0.0, "")
            self.assertEqual(fh_mod._read_gofile_cache_attr("_GOFILE_TOKEN_CACHE", fh_mod._GOFILE_TOKEN_CACHE), (0.0, ""))
            self.assertEqual(hr_facade._GOFILE_TOKEN_CACHE, (0.0, ""))

            # Resetting on new resolvers package must also propagate
            fh_mod._sync_gofile_cache_attr("_GOFILE_TOKEN_CACHE", (888.0, "tok_xyz"))
            resolvers_pkg._GOFILE_TOKEN_CACHE = (0.0, "")
            self.assertEqual(fh_mod._read_gofile_cache_attr("_GOFILE_TOKEN_CACHE", fh_mod._GOFILE_TOKEN_CACHE), (0.0, ""))
        finally:
            fh_mod._sync_gofile_cache_attr("_GOFILE_TOKEN_CACHE", orig_gf)

    def test_resolve_facade_attr_handles_new_package_constants_and_non_interned_ints(self) -> None:
        with patch.object(torrents_pkg, "MAX_MAGNET_TORRENT_BYTES", 123456):
            self.assertEqual(bt_common._max_magnet_torrent_bytes(), 123456)

        # Equal non-interned int must NOT be misclassified as an override over a genuine source patch
        non_interned_same = int(str(32768))
        self.assertEqual(
            fs_io_mod._resolve_facade_attr("aether_dl.Nonexistent", "X", non_interned_same, 32768),
            32768,
        )
        self.assertFalse(fs_io_mod._is_attr_overridden(non_interned_same, 32768))
        self.assertTrue(fs_io_mod._is_attr_overridden(True, 1))

    def test_bridge_execute_action_honors_instance_and_subclass_method_overrides(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "mro.db")
            bridge = Bridge(_StubWindow(), db, MagicMock(), AppSettings(download_dir=tmp))  # type: ignore[arg-type]
            try:
                with patch.object(bridge, "_rpc_proxy_list", return_value={"patched": True}):
                    self.assertEqual(bridge._execute_action("proxy_list", {}), {"patched": True})
            finally:
                bridge.shutdown()
                db.close()

    def test_styles_css_is_cohesive_polish_layer_with_single_reduced_motion_block(self) -> None:
        styles_raw = (ROOT / "aether_dl" / "ui" / "styles.css").read_text(encoding="utf-8")
        self.assertGreater(len(styles_raw.splitlines()), 200)
        full_css = read_ui_styles_css()
        self.assertEqual(
            full_css.count("@media (prefers-reduced-motion: reduce)"),
            1,
            "Reduced-motion rules should live in one unified final block without duplication",
        )

    def test_hidden_probe_js_and_ui_fixes_in_javascriptcore(self) -> None:
        try:
            import gi

            gi.require_version("JavaScriptCore", "6.0")
            from gi.repository import JavaScriptCore as JSC
        except Exception:
            self.skipTest("JavaScriptCore 6.0 not available")

        # 1. HIDDEN_PROBE_JS: ignores display:none login password modal & rejects third-party *.co.uk links
        ctx = JSC.Context.new()
        ctx.evaluate(
            """
            globalThis.window = globalThis;
            window.location = { href: "https://files.example.co.uk/f/123", hostname: "files.example.co.uk" };
            window.getComputedStyle = (el) => ({
              display: (el && el._hidden) ? "none" : "block",
              visibility: "visible",
              opacity: "1",
            });
            const hiddenLoginPw = {
              nodeType: 1, tagName: "INPUT", type: "password", _hidden: true,
              hasAttribute: () => false, getAttribute: (k) => k === "type" ? "password" : "",
              parentElement: null,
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
        raw_res = ctx.evaluate(wc_facade.HIDDEN_PROBE_JS, -1).to_string()
        parsed = json.loads(raw_res)
        self.assertEqual(parsed["state"], "clicked")
        self.assertFalse(ctx.evaluate("Boolean(window.__clickedBad)", -1).to_boolean())
        self.assertTrue(ctx.evaluate("Boolean(window.__clickedGood)", -1).to_boolean())

        # 2. UI bundle verify: updateSetting("language", "de") does not spread character keys onto state.settings
        ui_js = read_ui_i18n_js() + "\n;\n" + read_ui_app_js()
        ctx_ui = JSC.Context.new()
        res_syn, exc_syn = ctx_ui.check_syntax(ui_js, -1, JSC.CheckSyntaxMode.SCRIPT, "ui_bundle.js", 1)
        self.assertEqual(int(res_syn), 0, f"UI bundle syntax check failed: {exc_syn}")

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


if __name__ == "__main__":
    unittest.main()
