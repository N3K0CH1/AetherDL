# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""v1.8.0 modular architecture, facade dual-patchability, Bridge RPC registry, and engine improvement tests."""

from __future__ import annotations

import ast
import http.client
import os
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch
import urllib.parse

import aether_dl.archives as archives_mod
import aether_dl.bridge as bridge_mod
from aether_dl.bridge import Bridge
import aether_dl.capture as capture_pkg
import aether_dl.capture.js_loader as js_loader_mod
from aether_dl.database import Database
import aether_dl.debrid as debrid_mod
import aether_dl.downloader as dl_facade
import aether_dl.engine as engine_pkg
from aether_dl.engine.chunk_coordinator import ChunkPoolCoordinator
from aether_dl.engine.limiter import SpeedMeter
import aether_dl.fs_io as fs_io_mod
import aether_dl.host_resolvers as hr_facade
from aether_dl.models import AppSettings, DownloadItem
import aether_dl.net_utils as net_mod
import aether_dl.resolvers as resolvers_pkg
import aether_dl.torrent_engine as te_facade
import aether_dl.torrents as torrents_pkg
import aether_dl.web_capture as wc_facade
import aether_dl.win_window as ww_mod
from tests.ui_bundle import (
    list_ordered_ui_scripts,
    list_ordered_ui_stylesheets,
    load_ui_i18n_translations_dict,
)

ROOT = Path(__file__).resolve().parent.parent


class _DummyWindow:
    def __init__(self) -> None:
        self.evals: list[str] = []

    def eval_js(self, script: str) -> None:
        self.evals.append(script)

    def send_notification(self, title: str, body: str) -> None:
        pass


class ModularCodebaseStructureTests(unittest.TestCase):
    """Guard against mega-file regression, missing SPDX headers, or broken cross-module facades."""

    def test_backend_and_frontend_module_line_count_ceilings_and_spdx_headers(self) -> None:
        py_files = sorted((ROOT / "aether_dl").rglob("*.py"))
        self.assertGreaterEqual(len(py_files), 50)
        for py_file in py_files:
            rel = str(py_file.relative_to(ROOT))
            text = py_file.read_text(encoding="utf-8")
            lines = text.splitlines()
            self.assertLessEqual(
                len(lines),
                3100,
                f"Backend module {rel} grew to {len(lines)} lines (keep modules modular and < 3100 lines)",
            )
            self.assertIn("SPDX-License-Identifier: GPL-3.0-or-later", "\n".join(lines[:6]), rel)

        # Facade entry points must remain thin, clean re-export facades
        for facade_rel, ceiling in (
            ("aether_dl/downloader.py", 400),
            ("aether_dl/torrent_engine.py", 350),
            ("aether_dl/host_resolvers.py", 350),
            ("aether_dl/web_capture.py", 300),
        ):
            line_cnt = len((ROOT / facade_rel).read_text(encoding="utf-8").splitlines())
            self.assertLessEqual(line_cnt, ceiling, f"{facade_rel} should remain a thin facade (got {line_cnt}L)")

        # UI and capture JS/CSS modules must remain well-bounded and carry SPDX headers
        ui_assets = (
            sorted((ROOT / "aether_dl" / "ui").rglob("*.js"))
            + sorted((ROOT / "aether_dl" / "ui").rglob("*.css"))
            + sorted((ROOT / "aether_dl" / "capture" / "js").rglob("*.js"))
            + sorted((ROOT / "aether_dl" / "capture" / "js").rglob("*.css"))
        )
        self.assertGreaterEqual(len(ui_assets), 22)
        for asset in ui_assets:
            rel = str(asset.relative_to(ROOT))
            text = asset.read_text(encoding="utf-8")
            lines = text.splitlines()
            self.assertLessEqual(
                len(lines),
                2500,
                f"Frontend asset {rel} grew to {len(lines)} lines (keep UI files modular and < 2500 lines)",
            )
            self.assertIn("SPDX-License-Identifier: GPL-3.0-or-later", "\n".join(lines[:8]), rel)

    def test_capture_standalone_js_and_css_assets_load_and_pass_jsc_syntax(self) -> None:
        expected_assets = (
            "cmp_hide.css",
            "cmp_auto_reject.js",
            "anti_overlay_guard.js",
            "flow_assistant_probe.js",
            "hidden_probe.js",
            "webview2_shim.js",
        )
        for name in expected_assets:
            content = js_loader_mod.load_capture_asset(name)
            self.assertTrue(content.strip(), f"Capture asset {name} should be non-empty")

        # Also test _MEIPASS resolution for capture assets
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

        # If JavaScriptCore 6.0 is available (Linux dev & CI), syntax-check every standalone JS file
        try:
            import gi

            gi.require_version("JavaScriptCore", "6.0")
            from gi.repository import JavaScriptCore as JSC
        except Exception:
            JSC = None  # type: ignore[assignment]

        if JSC is not None:
            ctx = JSC.Context.new()
            all_js = sorted((ROOT / "aether_dl" / "ui").rglob("*.js")) + sorted(
                (ROOT / "aether_dl" / "capture" / "js").rglob("*.js")
            )
            self.assertGreaterEqual(len(all_js), 17)
            for js_path in all_js:
                src = js_path.read_text(encoding="utf-8")
                res, exc = ctx.check_syntax(src, -1, JSC.CheckSyntaxMode.SCRIPT, str(js_path.relative_to(ROOT)), 1)
                self.assertEqual(int(res), 0, f"JSC syntax failure in {js_path}: {exc}")
                self.assertIsNone(exc, f"JSC syntax exception in {js_path}: {exc}")

    def test_split_i18n_bundle_preserves_complete_12_language_key_parity(self) -> None:
        trans = load_ui_i18n_translations_dict()
        expected_langs = {"en", "de", "es", "fr", "pt", "it", "ru", "pl", "tr", "ja", "zh", "ko"}
        self.assertEqual(set(trans.keys()), expected_langs)
        en_keys = set(trans["en"].keys())
        self.assertGreater(len(en_keys), 500)
        for lang in sorted(expected_langs - {"en"}):
            self.assertEqual(set(trans[lang].keys()), en_keys, f"Key parity mismatch in language '{lang}'")

    def test_pyinstaller_spec_bundles_capture_js_and_discovers_all_subpackages(self) -> None:
        spec_text = (ROOT / "aether_dl.spec").read_text(encoding="utf-8")
        self.assertIn('"aether_dl/ui"', spec_text)
        self.assertIn('"aether_dl/capture/js"', spec_text)
        self.assertIn('for sub_pkg in ("aether_dl", "yt_dlp_ejs"):', spec_text)
        self.assertIn("collect_submodules(sub_pkg)", spec_text)
        for mod_name in (
            "aether_dl.fs_io",
            "aether_dl.archives",
            "aether_dl.engine",
            "aether_dl.capture",
            "aether_dl.torrents",
            "aether_dl.resolvers",
        ):
            self.assertIn(f'"{mod_name}"', spec_text)
        # Verify all 4 subpackages are proper importable Python packages with __init__.py
        for pkg in (capture_pkg, torrents_pkg, resolvers_pkg, engine_pkg):
            self.assertEqual(Path(pkg.__file__).name, "__init__.py")


class BridgeRegistryAndEncapsulationTests(unittest.TestCase):
    """Verify Bridge uses O(1) table-driven RPC dispatch and zero private DownloadManager reach-ins."""

    def test_bridge_rpc_registry_completeness_and_zero_private_downloader_reach_ins(self) -> None:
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

        # Bridge must NEVER touch self.downloader._lock, self.downloader._items, or private downloader helpers
        bridge_src = (ROOT / "aether_dl" / "bridge.py").read_text(encoding="utf-8")
        tree = ast.parse(bridge_src, filename="aether_dl/bridge.py")
        forbidden_downloader_privates: list[str] = []
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Attribute)
                and node.attr.startswith("_")
                and isinstance(node.value, ast.Attribute)
                and node.value.attr == "downloader"
            ):
                forbidden_downloader_privates.append(f"line {node.lineno}: downloader.{node.attr}")
        self.assertEqual(
            forbidden_downloader_privates,
            [],
            f"Bridge reached into private DownloadManager attributes: {forbidden_downloader_privates}",
        )

    def test_download_manager_public_thread_safe_query_methods_and_unknown_rpc_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "arch.db")
            mgr = None
            bridge = None
            try:
                cfg = AppSettings(download_dir=tmp)
                mgr = dl_facade.DownloadManager(db, cfg)
                win = _DummyWindow()
                bridge = Bridge(win, db, mgr, cfg)  # type: ignore[arg-type]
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

                found_by_id = mgr.find_item_dict_by_id_or_path(download_id="dl-pub-1")
                self.assertIsNotNone(found_by_id)
                found_by_path = mgr.find_item_dict_by_id_or_path(raw_path=str(target_file))
                self.assertIsNotNone(found_by_path)
                assert found_by_path is not None
                self.assertEqual(found_by_path["id"], "dl-pub-1")

                redl = mgr.get_redownload_source("dl-pub-1")
                self.assertEqual(redl["url"], "https://cdn.example.com/sample.bin")

                # Duplicate active torrent guard in get_redownload_source
                ih = "a" * 40
                tor_done = DownloadItem(
                    id="tor-done",
                    url=f"magnet:?xt=urn:btih:{ih}&dn=Ubuntu",
                    filename="Ubuntu.iso",
                    save_dir=tmp,
                    engine="torrent",
                    status="completed",
                )
                tor_active = DownloadItem(
                    id="tor-active",
                    url=f"magnet:?xt=urn:btih:{ih}&dn=Ubuntu",
                    filename="Ubuntu.iso",
                    save_dir=tmp,
                    engine="torrent",
                    status="downloading",
                )
                with mgr._lock:
                    mgr._items[tor_done.id] = tor_done
                    mgr._items[tor_active.id] = tor_active
                with self.assertRaises(RuntimeError):
                    mgr.get_redownload_source("tor-done")

                # Thread-safe capture cooldown persistence
                ok = mgr.record_capture_cooldown(
                    "dl-pub-1",
                    host_key="example.com",
                    quota_reset_at=12345.0,
                    error="Wait 5m",
                )
                self.assertTrue(ok)
                updated = mgr.get_item_dict("dl-pub-1")
                assert updated is not None
                self.assertEqual(updated["host_key"], "example.com")
                self.assertEqual(updated["quota_reset_at"], 12345.0)
                self.assertEqual(updated["error"], "Wait 5m")
            finally:
                if bridge is not None:
                    bridge.shutdown()
                if mgr is not None:
                    mgr.shutdown()
                db.close()


class EngineAndHelperImprovementsTests(unittest.TestCase):
    """Test ChunkPoolCoordinator, callable_accepts_kwarg, facade patch hooks, debrid safety, and WebView2 asset server."""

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
                    # Attempt straggler bisection concurrently while pwrite is in-flight out-of-lock
                    with coord.lock:
                        # Confirm in_flight_end covers the pending write range [0, len(data))
                        self.assertEqual(coord.in_flight_end.get(0), offset + len(data))
                        new_idx = coord.bisect_largest_locked()
                        bisect_attempted_during_write.append(new_idx)
                    real_pwrite(fd_arg, data, offset, fallback_lock=fallback_lock)

                buf = bytearray(b"A" * (1024 * 1024))
                with patch("aether_dl.engine.chunk_coordinator._pwrite_all", side_effect=_intercept_pwrite):
                    new_pos, cur_end, finished = coord.flush_coalesced_buffer(
                        fd,
                        0,
                        0,
                        buf,
                        io_fallback_lock=io_lock,
                        meter=meter,
                    )

                self.assertEqual(len(buf), 0)
                self.assertEqual(new_pos, 1024 * 1024)
                self.assertEqual(bisect_attempted_during_write, [1])
                # Victim chunk 0's end must NEVER be cut below in_flight_end (1 MiB)!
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

        # Verify DownloadManager._call_resolve_file_host propagates genuine internal TypeError
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "sig.db")
            mgr = None
            try:
                mgr = dl_facade.DownloadManager(db, AppSettings(download_dir=tmp))
                with patch.object(dl_facade, "resolve_file_host", side_effect=_buggy_fn):
                    with self.assertRaisesRegex(TypeError, "genuine internal bug"):
                        mgr._call_resolve_file_host(
                            "https://example.com/file.zip",
                            cookie_jar=None,
                            proxy_url=None,
                            local_address="0.0.0.0",
                        )

                with patch.object(dl_facade, "resolve_file_host", side_effect=_narrow_fn):
                    res = mgr._call_resolve_file_host(
                        "https://example.com/file.zip",
                        cookie_jar=None,
                        proxy_url=None,
                        local_address="0.0.0.0",
                    )
                    self.assertEqual(res, "https://example.com/file.zip")
            finally:
                if mgr is not None:
                    mgr.shutdown()
                db.close()

    def test_dual_patchable_facades_propagate_monkeypatches_cleanly(self) -> None:
        # 1. Patching legacy facade `aether_dl.downloader.find_7z` reaches `aether_dl.archives._dl_attr("find_7z", ...)`
        def sentinel() -> str:
            return "/custom/7zz-from-facade"

        with patch.object(dl_facade, "find_7z", sentinel):
            resolved = archives_mod._dl_attr("find_7z", archives_mod.find_7z, archives_mod._ORIG_FIND_7Z)
            self.assertIs(resolved, sentinel)

        # 2. Patching subpackage `aether_dl.archives.find_7z` directly also takes priority
        def sub_sentinel() -> str:
            return "/custom/7zz-from-subpackage"

        with patch.object(archives_mod, "find_7z", sub_sentinel):
            resolved_sub = archives_mod._dl_attr("find_7z", archives_mod.find_7z, archives_mod._ORIG_FIND_7Z)
            self.assertIs(resolved_sub, sub_sentinel)

        # 3. Facade identity checks for key public symbols
        self.assertIs(wc_facade.CaptureSessionManager, capture_pkg.CaptureSessionManager)
        self.assertIs(te_facade.create_torrent_backend, torrents_pkg.create_torrent_backend)
        self.assertIs(hr_facade.resolve_file_host, resolvers_pkg.resolve_file_host)

        # 4. Two-way dual-patchability across engine/hooks.py, resolvers, and torrents
        import aether_dl.engine.hooks as engine_hooks
        import aether_dl.platform_utils as pu_mod
        import aether_dl.resolvers.filehosters as fh_mod
        import aether_dl.torrents.aria2 as aria2_mod
        import aether_dl.torrents.bencode as bt_bencode
        import aether_dl.torrents.discovery as bt_disc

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

    def test_qa_round1_bridge_mock_guards_type_hints_and_debrid_redaction_edge_cases(self) -> None:
        import typing

        # 1. typing.get_type_hints must resolve cleanly on DownloadManager mixin methods
        self.assertIsInstance(typing.get_type_hints(dl_facade.DownloadManager._try_safe_reconnect), dict)
        self.assertIsInstance(typing.get_type_hints(dl_facade.DownloadManager.register_webkit_download), dict)

        # 2. debrid._redact_secret never self-corrupts '[REDACTED]' and never leaks '%25' suffixes
        self.assertEqual(debrid_mod._redact_secret("token RED failed", "RED"), "token [REDACTED] failed")
        self.assertEqual(
            debrid_mod._redact_secret("GET https://api.example/x?k=secret%25&v=1", "secret%"),
            "GET https://api.example/x?k=[REDACTED]&v=1",
        )

        # 3. Bridge with a MagicMock downloader never creates `<MagicMock ...>` folders on disk
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "mock_guard.db")
            bridge = None
            try:
                dl_dir = Path(tmp) / "Downloads"
                dl_dir.mkdir()
                cfg = AppSettings(download_dir=str(dl_dir))
                mock_dl = MagicMock(name="dl/mock")
                bridge = Bridge(_DummyWindow(), db, mock_dl, cfg)  # type: ignore[arg-type]
                with patch.object(bridge_mod, "open_path", return_value=True) as open_mock:
                    res = bridge._execute_action("open_folder", {})
                    self.assertEqual(res, {"ok": True})
                    open_mock.assert_called_once_with(dl_dir)
                self.assertEqual(
                    [p.name for p in Path(tmp).iterdir() if p.name.startswith("<MagicMock")],
                    [],
                )
                with self.assertRaises(FileNotFoundError):
                    bridge._execute_action("open_file", {"id": "nonexistent"})
                with self.assertRaises(ValueError):
                    bridge._execute_action("download_redownload", {"id": "nonexistent"})
            finally:
                if bridge is not None:
                    bridge.shutdown()
                db.close()

    def test_debrid_redacts_proxy_credentials_and_survives_non_json_domain_list(self) -> None:
        scrubbed = debrid_mod._redact_secret(
            "Proxy connect error via socks5://alice:Sup3rS3cret!@10.0.0.2:1080 with token myApiKey123",
            "myApiKey123",
            proxy_url="socks5://alice:Sup3rS3cret%21@10.0.0.2:1080",
        )
        self.assertNotIn("myApiKey123", scrubbed)
        self.assertNotIn("Sup3rS3cret", scrubbed)

        # Real-Debrid returning HTML maintenance page with HTTP 200 must return empty frozenset without JSONDecodeError
        debrid_mod.invalidate_domain_cache()
        fake_resp = SimpleNamespace(status_code=200, json=MagicMock(side_effect=ValueError("Not JSON")))
        fake_client = MagicMock()
        fake_client.__enter__.return_value = fake_client
        fake_client.get.return_value = fake_resp
        with patch.object(debrid_mod, "_make_debrid_client", return_value=fake_client):
            doms = debrid_mod.get_provider_domains("realdebrid")
            self.assertEqual(doms, frozenset())
        debrid_mod.invalidate_domain_cache()

    def test_windows_localhost_server_serves_modular_ui_scripts_and_stylesheets_and_scopes_shim(self) -> None:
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

                # Root index.html gets WEBKIT_SHIM_JS injected
                st_idx, ct_idx, body_idx = _get("index.html")
                self.assertEqual(st_idx, 200)
                self.assertIn("text/html", ct_idx)
                self.assertIn(b"window.webkit.messageHandlers.aether", body_idx)

                # Every ordered stylesheet in index.html resolves with 200 & text/css
                ui_dir = ROOT / "aether_dl" / "ui"
                for css_path in list_ordered_ui_stylesheets():
                    rel = css_path.relative_to(ui_dir).as_posix()
                    st, ct, body = _get(rel)
                    self.assertEqual(st, 200, rel)
                    self.assertIn("text/css", ct, rel)
                    self.assertGreater(len(body), 50, rel)

                # Every ordered script in index.html (i18n/*.js, js/*.js, app.js) resolves with 200 & javascript MIME
                for js_path in list_ordered_ui_scripts():
                    rel = js_path.relative_to(ui_dir).as_posix()
                    st, ct, body = _get(rel)
                    self.assertEqual(st, 200, rel)
                    self.assertIn("javascript", ct, rel)
                    self.assertGreater(len(body), 50, rel)
            finally:
                srv.stop()

            # Explicit isolated ui_root must never escape to the global repo checkout
            isolated_root = Path(tmp) / "empty_bundle"
            isolated_root.mkdir()
            srv_iso = ww_mod._LocalHostBridgeServer(
                on_handoff=lambda _a: None,
                ui_root=isolated_root,
                instance_path=Path(tmp) / "iso_instance.json",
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

    def test_archives_import_tolerates_optional_c_ext_attribute_error_under_simulated_win32(self) -> None:
        import subprocess
        import sys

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

    def test_qa_round2_process_kill_non_leader_canonical_patches_redaction_and_win_exec(self) -> None:
        import subprocess
        import sys
        import time
        import typing

        import aether_dl.capture.policy as cap_policy
        import aether_dl.engine.hooks as engine_hooks
        import aether_dl.platform_utils as pu_mod
        import aether_dl.proxy_manager as pm_mod
        import aether_dl.resolvers.dispatch as rdisp
        import aether_dl.torrents.discovery as bt_disc

        # 1. terminate_process_tree kills a child process WITHOUT start_new_session=True (pgid != proc.pid) promptly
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
                elapsed = time.monotonic() - t0
                self.assertIsNotNone(child.poll(), "Non-session-leader child must be terminated, not leaked")
                self.assertLess(elapsed, 1.5)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=1.0)

        # 2. typing.get_type_hints resolves cleanly across http_single and chromium_manager methods
        self.assertIsInstance(typing.get_type_hints(dl_facade.DownloadManager._download_http), dict)
        self.assertIsInstance(typing.get_type_hints(dl_facade.DownloadManager._run_single_stream_http), dict)
        self.assertIsInstance(typing.get_type_hints(wc_facade.ChromiumCaptureManager._terminate_proc), dict)
        self.assertIsInstance(typing.get_type_hints(wc_facade.ChromiumCaptureManager._on_ws_disconnect), dict)

        # 3. Canonical module & aliased-symbol patches propagate everywhere
        with patch.object(pu_mod, "find_binary", return_value="/patched/aria2c"):
            self.assertEqual(bt_disc._find_binary("aria2c"), "/patched/aria2c")

        def _custom_rfh(*_a: object, **_kw: object) -> list[object]:
            return []

        with patch.object(rdisp, "resolve_file_host", _custom_rfh):
            self.assertIs(engine_hooks.get_resolve_file_host_fn(), _custom_rfh)

        # Reduced-signature side_effect on web_capture.probe_http works when proxy_url is set
        def _narrow_probe(url: str, extra_headers: object = None, user_agent: str = "") -> dict[str, object]:
            return {"resolved_url": url, "status_code": 200}

        with patch.object(wc_facade, "probe_http", side_effect=_narrow_probe):
            pr = cap_policy._probe_with_optional_proxy(
                "https://example.com/a.zip",
                proxy_url="http://127.0.0.1:8080",
            )
            self.assertEqual(pr["status_code"], 200)

        # 4. Single-pass redaction never self-corrupts '[REDACTED]' when secret/unquoted variant is 'RED'
        self.assertEqual(
            debrid_mod._redact_secret("token %52%45%44 failed", "%52%45%44"),
            "token [REDACTED] failed",
        )
        self.assertEqual(
            net_mod.redact_proxy_error("err http://u:RED@1.2.3.4:8080", "http://u:RED@1.2.3.4:8080"),
            "err http://[REDACTED]@1.2.3.4:8080",
        )
        self.assertEqual(
            pm_mod.redact_proxy_secrets("err http://u:ACT@1.2.3.4:8080 with ACT", ["ACT"]),
            "err http://[REDACTED]@1.2.3.4:8080 with [REDACTED]",
        )

        # 5. Windows executable check rejects extensionless regular files
        with tempfile.TemporaryDirectory() as tmp:
            no_ext = Path(tmp) / "7z"
            no_ext.write_text("not a win32 PE", encoding="utf-8")
            no_ext.chmod(0o755)
            exe_f = Path(tmp) / "7z.exe"
            exe_f.write_bytes(b"MZ")
            self.assertFalse(pu_mod._is_executable_file(no_ext, windows=True))
            self.assertTrue(pu_mod._is_executable_file(exe_f, windows=True))

        # 6. _windows_registry_tool_dirs prevents ABA id(winreg) collisions and invalidates on OpenKey patch
        import sys as _sys

        pu_mod._WIN_REG_TOOLS_CACHE = None
        try:
            with tempfile.TemporaryDirectory() as td:
                d1 = Path(td) / "WinRAR_Reg"
                d1.mkdir()
                d2 = Path(td) / "Reg7Zip"
                d2.mkdir()
                d3 = Path(td) / "Patched7Zip"
                d3.mkdir()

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
                    with patch.object(pu_mod, "_on_windows", return_value=True), patch.dict(_sys.modules, {"winreg": w}):
                        return pu_mod._windows_registry_tool_dirs()

                r1 = _call_ephemeral_winreg("WinRAR.exe", f"{d1};")
                self.assertIn(d1, r1)
                r2 = _call_ephemeral_winreg("7-Zip", str(d2))
                self.assertIn(d2, r2)
                self.assertNotIn(d1, r2)

                # Also verify patching QueryValueEx on the same persistent winreg object invalidates cache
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
                with (
                    patch.object(pu_mod, "_on_windows", return_value=True),
                    patch.dict(_sys.modules, {"winreg": persistent_w}),
                ):
                    self.assertIn(d2, pu_mod._windows_registry_tool_dirs())
                    with patch.object(
                        persistent_w,
                        "QueryValueEx",
                        lambda _k, vn: (str(d3), 1) if vn == "Path" else (_ for _ in ()).throw(OSError()),
                    ):
                        r3 = pu_mod._windows_registry_tool_dirs()
                        self.assertIn(d3, r3)
        finally:
            pu_mod._WIN_REG_TOOLS_CACHE = None


if __name__ == "__main__":
    unittest.main()
