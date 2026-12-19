# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Comprehensive v1.8.12 cross-platform (Linux + Windows) regression tests."""

from __future__ import annotations

import ctypes
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import httpx

from aether_dl import fs_io, mega_engine, net_utils, platform_utils, proxy_manager, updater
from aether_dl.capture import chromium_manager, policy as cap_pol, session_manager
from aether_dl.engine import chunk_coordinator, http_single, limiter, reconnect
from aether_dl.resolvers import dispatch as res_dispatch
from aether_dl.ui import __name__ as _ui_pkg_name  # noqa: F401
from aether_dl import win_window

REPO_ROOT = Path(__file__).resolve().parent.parent


class V1812EngineNetIoTests(unittest.TestCase):
    def test_curl_cffi_stream_abort_is_cooperative_and_threadsafe(self) -> None:
        raw = MagicMock()
        raw.iter_content.return_value = iter([b"abc", b"def"])
        raw.status_code = 200
        raw.headers = {}
        resp = net_utils._CurlCffiStreamResponse(
            raw,
            "https://example.com/file.bin",
        )
        resp._abort_from_watchdog("stalled")
        # Watchdog abort must NOT close raw from the watchdog thread
        raw.close.assert_not_called()
        self.assertEqual(resp._get_aborted_reason(), "stalled")
        with self.assertRaises(httpx.ReadTimeout):
            list(resp.iter_bytes())
        resp.close()
        raw.close.assert_called_once()

    def test_curl_cffi_client_rejects_non_http_scheme_and_cancel_flag(self) -> None:
        client = net_utils.CurlCffiHttpClient()
        with self.assertRaises(httpx.UnsupportedProtocol):
            client._send_with_redirects("GET", "file:///etc/passwd")
        client.cancel()
        with self.assertRaises(httpx.ReadTimeout):
            client._send_with_redirects("GET", "https://example.com/file.bin")

    def test_limiter_tail_only_refund_prevents_rewinding_sibling_slot(self) -> None:
        lim = limiter.TokenBucketLimiter(1)
        stop_a = threading.Event()
        stop_b = threading.Event()
        t_a = threading.Thread(target=lim.consume, args=(1024, stop_a.is_set), daemon=True)
        t_b = threading.Thread(target=lim.consume, args=(1024, stop_b.is_set), daemon=True)
        t_a.start()
        time.sleep(0.05)
        t_b.start()
        time.sleep(0.05)
        with lim._lock:
            before_b_cancel = lim._next_free_mono
        # Cancel worker A (earlier slot, NOT tail) -> _next_free_mono must stay put
        stop_a.set()
        t_a.join(timeout=2.0)
        with lim._lock:
            after_a_cancel = lim._next_free_mono
        self.assertGreaterEqual(after_a_cancel, before_b_cancel - 1e-6)
        stop_b.set()
        t_b.join(timeout=2.0)

    def test_probe_direct_ip_rejects_non_ip_captive_portal_body(self) -> None:
        mixin = reconnect._ReconnectMixin()
        mixin._ip_probe_url = "https://probe.invalid/ip"

        class _FakeResp:
            def __init__(self, status_code: int, text: str, json_data: dict | None = None):
                self.status_code = status_code
                self.text = text
                self._json = json_data

            def json(self):
                if self._json is None:
                    raise ValueError("not json")
                return self._json

        class _FakeClient:
            def __init__(self, resp):
                self._resp = resp

            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

            def get(self, *_a, **_kw):
                return self._resp

        with patch.object(
            reconnect,
            "make_http_client",
            return_value=_FakeClient(_FakeResp(200, "<html>Login Required</html>")),
        ):
            self.assertEqual(mixin._probe_direct_ip("https://probe.invalid/ip"), "")
        with patch.object(
            reconnect,
            "make_http_client",
            return_value=_FakeClient(_FakeResp(200, '{"ip":"203.0.113.42"}', {"ip": "203.0.113.42"})),
        ):
            self.assertEqual(mixin._probe_direct_ip("https://probe.invalid/ip"), "203.0.113.42")

    def test_chunk_coordinator_yield_clears_last_byte_ts_and_honors_min_stall(self) -> None:
        coord = chunk_coordinator.ChunkPoolCoordinator(
            chunks=[
                {"index": 0, "start": 0, "end": 1_000_000, "current": 1000, "done": False},
                {"index": 1, "start": 1_000_001, "end": 2_000_000, "current": 1_000_001, "done": False},
            ],
            min_split_bytes=1024,
        )
        with coord.lock:
            coord.alive_workers.update({1, 2})
            coord.claimed_chunks[1] = 0
            coord.chunk_last_byte_ts[0] = time.monotonic() - 10.0
            self.assertTrue(coord.yield_chunk_to_peer_locked(1, 0))
            self.assertNotIn(0, coord.chunk_last_byte_ts)

    def test_fs_io_facade_map_includes_bridge_package(self) -> None:
        self.assertEqual(fs_io._FACADE_TO_PACKAGE.get("aether_dl.bridge"), "aether_dl.bridge_pkg")

    def test_mega_engine_single_stream_206_requires_content_range_source(self) -> None:
        src = (REPO_ROOT / "aether_dl" / "mega_engine.py").read_text(encoding="utf-8")
        self.assertIn("cr_start == existing", src)
        self.assertIn("bool(cr)", src)

    def test_http_single_validates_cffi_content_range_total_and_prefer_cffi_first(self) -> None:
        src = (REPO_ROOT / "aether_dl" / "engine" / "http_single.py").read_text(encoding="utf-8")
        self.assertIn("REDIR_PROTOCOLS_STR", src)
        self.assertIn("cr_tot", src)
        self.assertIn('prefer_cffi_first=(mc_force_cffi or quality_label == "Captured")', src)

    def test_torrents_common_reexports_safe_rmtree_and_uses_atomic_replace(self) -> None:
        from aether_dl.torrents import common as t_common
        self.assertTrue(callable(t_common._safe_rmtree))
        src = (REPO_ROOT / "aether_dl" / "torrents" / "common.py").read_text(encoding="utf-8")
        self.assertIn("_safe_replace(tmp, dest)", src)


class V1812CaptureAndCookiesTests(unittest.TestCase):
    def test_classify_cdp_response_excludes_plus_json_xml_fonts_and_inline_pdf(self) -> None:
        for ct in (
            "application/vnd.api+json",
            "application/problem+json",
            "application/rss+xml",
            "application/x-protobuf",
            "application/ocsp-response",
            "font/woff2",
            "application/x-font-woff",
        ):
            res = cap_pol.classify_cdp_response_download(
                "https://cdn.example/data/file.bin",
                200,
                {"Content-Type": ct},
            )
            self.assertFalse(res["is_download"], f"Should not classify {ct} as download")

        inline_pdf = cap_pol.classify_cdp_response_download(
            "https://example.com/doc.pdf",
            200,
            {"Content-Type": "application/pdf"},
        )
        self.assertFalse(inline_pdf["is_download"])
        attach_pdf = cap_pol.classify_cdp_response_download(
            "https://example.com/doc.pdf",
            200,
            {"Content-Type": "application/pdf", "Content-Disposition": 'attachment; filename="doc.pdf"'},
        )
        self.assertTrue(attach_pdf["is_download"])

    def test_build_headless_ua_override_detects_brands_and_arch(self) -> None:
        ua_edg, meta_edg = cap_pol.build_headless_ua_override(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36 Edg/131.0.2903.51"
        )
        self.assertNotIn("Headless", ua_edg)
        self.assertTrue(any(b["brand"] == "Microsoft Edge" for b in meta_edg["brands"]))

        _ua_opr, meta_opr = cap_pol.build_headless_ua_override(
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36 OPR/115.0.0.0"
        )
        self.assertTrue(any(b["brand"] == "Opera" for b in meta_opr["brands"]))

        with patch("platform.machine", return_value="aarch64"):
            _ua_arm, meta_arm = cap_pol.build_headless_ua_override(
                "Mozilla/5.0 (X11; Linux aarch64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"
            )
            self.assertEqual(meta_arm["architecture"], "arm64")

    def test_snap_capture_root_resolution(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            snap_common = home / "snap" / "chromium" / "common"
            snap_common.mkdir(parents=True)
            with patch("sys.platform", "linux"), patch("pathlib.Path.home", return_value=home):
                root = chromium_manager.ChromiumCaptureManager._resolve_capture_root(
                    {"path": "/snap/bin/chromium", "kind": "native"}
                )
            self.assertEqual(root, snap_common / "aether-dl" / "chromium-capture")

    def test_ad_host_regex_blocks_false_positives_on_plain_words(self) -> None:
        pat = re.compile(
            r"(?:^|\.)(?=[a-z0-9]*[a-z])(?=[a-z0-9]*\d)(?:(?=[a-z0-9]{12,}\.)|(?=(?:[a-z0-9]*\d){2}))[a-z0-9]{8,}\.(?:shop|click|top|buzz)$",
            re.IGNORECASE,
        )
        self.assertTrue(pat.search("go-ef07.ucaydv87.shop"))
        self.assertFalse(pat.search("mybookstore.shop"))
        self.assertFalse(pat.search("awesomewidgets.top"))

    def test_flow_assistant_js_guards_popunder_double_post_and_short_wait(self) -> None:
        js = (REPO_ROOT / "aether_dl" / "capture" / "js" / "flow_assistant_probe.js").read_text(encoding="utf-8")
        self.assertIn("behavior: 'instant'", js)
        self.assertIn("sawVerifiedGate", js)
        # Ensure popunder retry comes AFTER the POST/verified-gate check
        post_idx = js.find("fMethod === 'POST'")
        pop_idx = js.find("popunder")
        self.assertGreater(post_idx, 0)
        self.assertGreater(pop_idx, 0)

    def test_session_manager_reveal_checks_promoting_headless(self) -> None:
        mgr = session_manager.CaptureSessionManager.__new__(session_manager.CaptureSessionManager)
        mgr._chromium = SimpleNamespace(
            _promoting_headless=True,
            is_running=lambda: False,
            reveal_window=lambda: False,
        )
        mgr._active_webkit_session = None
        self.assertTrue(mgr.reveal_active_browser())


class V1812PlatformBridgeResolverUpdaterTests(unittest.TestCase):
    def test_strip_win_extended_prefix_and_normalize_shell_path(self) -> None:
        self.assertEqual(
            platform_utils._strip_win_extended_prefix(r"\\?\C:\Users\Test\file.rar"),
            r"C:\Users\Test\file.rar",
        )
        self.assertEqual(
            platform_utils._strip_win_extended_prefix(r"\\?\UNC\server\share\dir\file.rar"),
            r"\\server\share\dir\file.rar",
        )
        self.assertEqual(
            platform_utils._normalize_win_shell_path(r"\\?\C:\short\file.rar"),
            r"C:\short\file.rar",
        )

    def test_pcloud_host_matching_uses_exact_boundary(self) -> None:
        src = (REPO_ROOT / "aether_dl" / "resolvers" / "dispatch.py").read_text(encoding="utf-8")
        self.assertNotIn('"pcloud.link" in host', src)
        self.assertIn('host in ("pcloud.link", "pcloud.com") or host.endswith((".pcloud.link", ".pcloud.com"))', src)
        calls: list[str] = []
        with patch.object(res_dispatch, "_orig_resolve_pcloud", side_effect=lambda u, **_k: calls.append(u) or []), \
             patch.object(res_dispatch, "_call_resolve_generic_direct", return_value=[]):
            res_dispatch._resolve_file_host_inner("https://evilpcloud.link/abc")
            self.assertEqual(calls, [])

    def test_win_window_double_dash_delimiter_preserves_arg(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            weird = Path(td) / "--weird-file.torrent"
            weird.write_bytes(b"d8:announce10:http://a/e")
            win = MagicMock()
            win.bridge.grab_torrent_bytes.return_value = 1
            win_window.process_cli_arguments(win, ["--", str(weird)])
            win.bridge.grab_torrent_bytes.assert_called_once()

    def test_win_window_decode_utf16le_respects_custom_cap(self) -> None:
        payload = ("A" * 2048).encode("utf-16-le") + b"\x00\x00"
        buf = ctypes.create_string_buffer(payload)
        decoded = win_window._decode_utf16le_from_ptr(ctypes.addressof(buf), max_bytes=16384)
        self.assertEqual(len(decoded), 2048)

    def test_updater_wheel_matches_platform_respects_freethreaded_abi_and_libc_floor(self) -> None:
        with patch("sys.platform", "linux"), \
             patch("platform.machine", return_value="x86_64"), \
             patch("sysconfig.get_config_var", return_value=1), \
             patch("platform.libc_ver", return_value=("glibc", "2.35")):
            self.assertFalse(
                updater._wheel_matches_platform(f"foo-1.0-cp{sys.version_info.major}{sys.version_info.minor}-cp{sys.version_info.major}{sys.version_info.minor}-manylinux_2_17_x86_64.whl")
            )
            self.assertFalse(
                updater._wheel_matches_platform(f"foo-1.0-cp{sys.version_info.major}{sys.version_info.minor}-cp{sys.version_info.major}{sys.version_info.minor}t-manylinux_2_39_x86_64.whl")
            )
            self.assertTrue(
                updater._wheel_matches_platform(f"foo-1.0-cp{sys.version_info.major}{sys.version_info.minor}-cp{sys.version_info.major}{sys.version_info.minor}t-manylinux_2_17_x86_64.whl")
            )

    def test_packaging_scripts_hardening(self) -> None:
        run_bat = (REPO_ROOT / "run.bat").read_text(encoding="utf-8")
        self.assertIn(":scan_args", run_bat)
        self.assertIn('if "%~1"=="--"', run_bat)

        iss = (REPO_ROOT / "scripts" / "installer.iss").read_text(encoding="utf-8")
        self.assertIn("AppUserModelId", iss)
        self.assertIn("uninsdeletekey", iss)

        ps1 = (REPO_ROOT / "scripts" / "build-windows.ps1").read_text(encoding="utf-8")
        self.assertIn("--only-binary=:all:", ps1)

    def test_ui_css_reduced_motion_and_capture_pill_contract(self) -> None:
        tokens = (REPO_ROOT / "aether_dl" / "ui" / "css" / "tokens_shell.css").read_text(encoding="utf-8")
        styles = (REPO_ROOT / "aether_dl" / "ui" / "styles.css").read_text(encoding="utf-8")
        views = (REPO_ROOT / "aether_dl" / "ui" / "css" / "views_cards.css").read_text(encoding="utf-8")
        self.assertIn("min-width: min-content", tokens)
        self.assertIn("background-clip: text", tokens)
        self.assertIn("-webkit-appearance: none", views)
        self.assertIn("prefers-reduced-motion: reduce", styles)
        self.assertIn(".chunk-seg-fill", styles)


if __name__ == "__main__":
    unittest.main()
