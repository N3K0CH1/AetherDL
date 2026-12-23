# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Comprehensive v1.8.14 full-codebase audit hardening regression tests (all 4 domains, Linux + Windows)."""

from __future__ import annotations

import http.cookiejar
import json
import os
from pathlib import Path
import re
import socket
import tempfile
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
import urllib.request
import zipfile

import httpx

from aether_dl import archives, cookies, debrid, fs_io, link_analyzer, net_utils, proxy_manager, updater
from aether_dl.bridge_pkg.capture_mixin import BridgeCaptureMixin
from aether_dl.capture import cdp_client, chromium_manager, policy
from aether_dl.models import AppSettings
from aether_dl.resolvers import cloud_shares as cs_mod
from aether_dl.torrents import aria2 as aria2_mod
from aether_dl.torrents import qbittorrent as qb_mod
from aether_dl.torrents import transmission as tr_mod

REPO_ROOT = Path(__file__).resolve().parent.parent


class V1814EngineNetTorrentsArchiveTests(unittest.TestCase):
    def test_idna_dots_ipv6_site_local_and_post_dns_ssrf_guard(self) -> None:
        self.assertTrue(net_utils.is_internal_url("http://127\u30020\u30020\u30021/"))
        self.assertTrue(net_utils.is_loopback_url("http://127\uff0e0\uff0e0\uff0e1/"))
        self.assertTrue(net_utils.is_internal_url("http://[fec0::1]/secret"))

        backend = net_utils._FastSyncBackend(block_internal_ips=True)
        fake_addr = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 80))]
        with patch("socket.getaddrinfo", return_value=fake_addr):
            with self.assertRaises(httpx.ConnectError):
                backend.connect_tcp("rebind.attacker.example", 80, timeout=1.0)

    def test_cookie_scope_no_shared_suffix_widening_and_localhost_matching(self) -> None:
        self.assertEqual(net_utils._cookie_scope_domain("user.github.io"), ".user.github.io")
        self.assertEqual(net_utils._cookie_scope_domain("shop.co.kr"), ".shop.co.kr")
        self.assertEqual(net_utils._cookie_scope_domain("bucket.s3.amazonaws.com"), "bucket.s3.amazonaws.com")

        jar = http.cookiejar.CookieJar()
        _hdrs, merged = net_utils.merge_cookie_header_into_jar({"Cookie": "sid=local123"}, jar, "http://localhost:8080/dl")
        extracted = net_utils._extract_jar_cookie_header(merged, "http://localhost:8080/dl")
        self.assertIn("sid=local123", extracted)

    def test_safe_rmtree_unlinks_symlink_without_chmod_dereference(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX symlink permissions test")
        with tempfile.TemporaryDirectory() as td:
            real_dir = Path(td) / "real"
            real_dir.mkdir()
            secret = real_dir / "keep.txt"
            secret.write_text("safe", encoding="utf-8")
            link = Path(td) / "link_to_real"
            link.symlink_to(real_dir)
            fs_io._safe_rmtree(link)
            self.assertFalse(link.is_symlink())
            self.assertTrue(secret.is_file())

    def test_windows_zip_backslash_directory_entry_extracts_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            zpath = Path(td) / "win.zip"
            dest = Path(td) / "out"
            with zipfile.ZipFile(zpath, "w") as zf:
                zf.writestr("sub\\dir\\", b"")
                zf.writestr("sub\\dir\\hello.txt", b"world")
            with patch("sys.platform", "win32"):
                archives._safe_extract_zip(zpath, dest)
            self.assertEqual((dest / "sub" / "dir" / "hello.txt").read_bytes(), b"world")

    def test_torrent_daemons_enable_localhost_auth_and_hide_aria2_secret_from_argv(self) -> None:
        # 1. qBittorrent config enables LocalHostAuth + CSRFProtection + PBKDF2
        qb_src = (REPO_ROOT / "aether_dl" / "torrents" / "qbittorrent.py").read_text(encoding="utf-8")
        self.assertIn(r"WebUI\\LocalHostAuth=true", qb_src)
        self.assertIn(r"WebUI\\CSRFProtection=true", qb_src)
        self.assertIn("Password_PBKDF2", qb_src)
        self.assertNotIn(r"WebUI\\LocalHostAuth=false", qb_src)
        self.assertNotIn(r"WebUI\\CSRFProtection=false", qb_src)
        self.assertTrue(hasattr(qb_mod, "QBittorrentRpcManager"))

        # 2. Transmission drops --no-auth and enables rpc-authentication-required
        tr_src = (REPO_ROOT / "aether_dl" / "torrents" / "transmission.py").read_text(encoding="utf-8")
        self.assertNotIn('"--no-auth"', tr_src)
        self.assertIn('"rpc-authentication-required": True', tr_src)
        self.assertTrue(hasattr(tr_mod, "TransmissionRpcManager"))

        # 3. aria2c passes --conf-path= instead of --rpc-secret= in argv
        ar_src = (REPO_ROOT / "aether_dl" / "torrents" / "aria2.py").read_text(encoding="utf-8")
        self.assertNotIn('f"--rpc-secret=', ar_src)
        self.assertIn("--conf-path=", ar_src)
        self.assertTrue(hasattr(aria2_mod, "Aria2RpcManager"))


class V1814CaptureCdpAndCookiesTests(unittest.TestCase):
    def test_cdp_eval_isolated_caches_world_and_never_downgrades_to_main_world(self) -> None:
        calls: list[tuple[str, dict]] = []

        class _WsOk:
            def call(self, method: str, params: dict, **_kw):
                calls.append((method, dict(params)))
                if method == "Page.getFrameTree":
                    return {"frameTree": {"frame": {"id": "F1"}}}
                if method == "Page.createIsolatedWorld":
                    return {"executionContextId": 77}
                if method == "Runtime.evaluate":
                    return {"result": {"value": "ok"}}
                return {}

        ws = _WsOk()
        cdp_client.cdp_eval_isolated(ws, "S1", "1+1")
        cdp_client.cdp_eval_isolated(ws, "S1", "2+2")
        # createIsolatedWorld called ONCE, cached across subsequent ticks
        self.assertEqual(sum(1 for m, _ in calls if m == "Page.createIsolatedWorld"), 1)
        eval_calls = [p for m, p in calls if m == "Runtime.evaluate"]
        self.assertEqual([p.get("contextId") for p in eval_calls], [77, 77])

        # Failing isolated world creation must raise, NEVER downgrade to Main World
        class _WsFail:
            def call(self, method: str, params: dict, **_kw):
                if method == "Page.getFrameTree":
                    raise RuntimeError("boom")
                raise AssertionError(f"Should not reach {method}")

        with self.assertRaises(RuntimeError):
            cdp_client.cdp_eval_isolated(_WsFail(), "S1", "1+1")

    def test_mutable_current_url_cannot_poison_internal_capture_guard(self) -> None:
        self.assertFalse(
            policy.is_preintercept_download_url(
                "http://127.0.0.1:8080/download/secret.zip",
                "https://victim.example/page",
                current_url="http://127.0.0.1:8080/",
            )
        )
        self.assertFalse(
            policy.is_safe_subframe_preintercept_url(
                "http://169.254.169.254/latest/meta-data/dl/x",
                "http://169.254.169.254/",
                "https://victim.example/page",
            )
        )

    def test_sanitize_flow_probe_handles_infinity_bad_ipv6_and_empty_host(self) -> None:
        r_inf = policy.sanitize_flow_probe_result('{"state":"cdp_click","x":1e309,"y":10}')
        self.assertIsNotNone(r_inf)
        assert r_inf is not None
        self.assertFalse(r_inf["coords_valid"])

        r_bad_v6 = policy.sanitize_flow_probe_result(
            '{"state":"idle","url":"http://[::1"}',
            trusted_url="https://victim.example/f",
        )
        self.assertIsNotNone(r_bad_v6)
        assert r_bad_v6 is not None
        self.assertEqual(r_bad_v6["url"], "https://victim.example/f")

        r_empty = policy.sanitize_flow_probe_result(
            '{"state":"idle","url":"https://"}',
            trusted_url="https://victim.example/f",
        )
        self.assertIsNotNone(r_empty)
        assert r_empty is not None
        self.assertEqual(r_empty["url"], "https://victim.example/f")

    def test_cookies_host_only_strict_and_ydl_source_sanitized(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            jar_file = Path(td) / "ck.txt"
            jar_file.write_text(
                "# Netscape HTTP Cookie File\n"
                "#HttpOnly_example.com\tFALSE\t/\tTRUE\t0\tsid\thostonly_val\n",
                encoding="utf-8",
            )
            jar = cookies._parse_netscape_cookie_jar(jar_file)
            req_exact = urllib.request.Request("https://example.com/file")
            jar.add_cookie_header(req_exact)
            self.assertIn("sid=hostonly_val", req_exact.get_header("Cookie") or "")

            req_sub = urllib.request.Request("https://sub.example.com/file")
            jar.add_cookie_header(req_sub)
            self.assertNotIn("hostonly_val", req_sub.get_header("Cookie") or "")

            with patch.dict(os.environ, {"XDG_CACHE_HOME": td, "LOCALAPPDATA": td}):
                cookies.save_capture_cookies([{"domain": "example.com", "name": "a", "value": "1"}])
                opts = cookies.ydl_cookie_opts("../../escape")
                cf = opts.get("cookiefile")
                if cf:
                    self.assertEqual(Path(cf).resolve().parent, (cookies._cache_dir() / "runs").resolve())

    def test_chromium_cancel_launch_drains_live_downloads_and_clears_active_stream(self) -> None:
        bridge = MagicMock()
        bridge.settings = AppSettings(download_dir=tempfile.gettempdir())
        cmgr = chromium_manager.ChromiumCaptureManager(bridge)
        dl_item = SimpleNamespace(id="dl-1")
        cmgr._live_downloads["g1"] = {
            "id": "g1",
            "handoff_mode": "browser",
            "cancelled": False,
            "dl_item": dl_item,
            "part_path": None,
        }
        self.assertTrue(cmgr.has_active_stream())
        cmgr.cancel_launch()
        self.assertFalse(cmgr.has_active_stream())
        self.assertEqual(cmgr._live_downloads, {})
        bridge.downloader.fail_webkit_download.assert_called_once_with("dl-1", "Capture cancelled")

    def test_unified_subframe_download_allows_cdn_and_blocks_evil_exe(self) -> None:
        orig = "https://filehost.example/f/1"
        self.assertTrue(policy.is_allowed_subframe_download("https://s3.amazonaws.com/bucket/a.zip", orig, orig))
        self.assertFalse(policy.is_allowed_subframe_download("https://evil-ad.example/payload.exe", orig, orig))
        self.assertFalse(policy.is_allowed_subframe_download("http://169.254.169.254/d/meta.bin", orig, orig))


class V1814BridgeResolversProxiesAndUiTests(unittest.TestCase):
    def test_extract_urls_survives_malformed_bracket_and_normalize_share_url_guards(self) -> None:
        urls = link_analyzer.extract_urls("See http://[not-ip]/foo and https://example.com/valid.zip")
        self.assertEqual(urls, ["https://example.com/valid.zip"])

        # notdropbox.com must NOT be mutated
        self.assertEqual(
            link_analyzer.normalize_share_url("https://notdropbox.com/s/abc/file.zip?dl=0"),
            "https://notdropbox.com/s/abc/file.zip?dl=0",
        )
        # Injected Google Drive id must NOT be interpolated unescaped
        evil_gd = "https://drive.google.com/open?id=abc%26evil=1"
        self.assertNotIn("&evil=1", link_analyzer.normalize_share_url(evil_gd))
        self.assertEqual(cs_mod._resolve_gdrive(evil_gd), [])

    def test_debrid_and_capture_unwrap_and_thumbnail_reject_internal_ssrf(self) -> None:
        self.assertEqual(link_analyzer._pick_thumbnail({"thumbnail": "http://169.254.169.254/a.png"}), "")
        self.assertEqual(link_analyzer._pick_thumbnail({"thumbnail": "http://127.0.0.1:8080/a.png"}), "")
        self.assertEqual(link_analyzer._pick_thumbnail({"thumbnail": "https://cdn.example.com/a.png"}), "https://cdn.example.com/a.png")

        debrid_src = (REPO_ROOT / "aether_dl" / "debrid.py").read_text(encoding="utf-8")
        self.assertIn("is_internal_url(direct)", debrid_src)
        self.assertTrue(hasattr(debrid, "unrestrict_link"))

        # on_capture_unwrapped rejects remote -> internal SSRF
        grab_mock = MagicMock()
        emit_mock = MagicMock()
        dummy_bridge = SimpleNamespace(
            _grab_lock=threading.Lock(),
            _grabbed=[SimpleNamespace(id="g1", url="https://shortener.example/x", save_dir="/tmp")],
            settings=AppSettings(download_dir=tempfile.gettempdir()),
            grab_links_from_text=grab_mock,
            emit_event=emit_mock,
            _emit_grabber_update=MagicMock(),
        )
        BridgeCaptureMixin.on_capture_unwrapped(dummy_bridge, "g1", "http://169.254.169.254/latest/meta-data/")
        grab_mock.assert_not_called()
        emit_mock.assert_called()

    def test_socks5_relay_always_remote_dns_and_loopback_shorthands_blocked(self) -> None:
        self.assertTrue(proxy_manager._is_loopback_host("0.0.0.0"))
        self.assertTrue(proxy_manager._is_loopback_host("::"))
        self.assertTrue(proxy_manager._is_loopback_host("127.1"))
        self.assertTrue(proxy_manager._is_loopback_host("2130706433"))

        seen_rdns: list[bool] = []
        with patch.object(
            updater,
            "_acquire_socks_http_relay",
            side_effect=lambda *_a, **kw: (seen_rdns.append(bool(kw.get("remote_dns"))), SimpleNamespace(proxy_url="http://127.0.0.1:49999"))[1],
        ):
            updater._resolve_pip_proxy_arg("socks5://127.0.0.1:9050", None)
        self.assertEqual(seen_rdns, [True])

    def test_updater_propagates_network_error_for_binary_only_packages(self) -> None:
        fake_cli = MagicMock()
        fake_cli.get.side_effect = httpx.ConnectError("proxy down")
        with self.assertRaises(httpx.ConnectError):
            updater.fetch_latest_pypi_version("deno", client=fake_cli)

    def test_ui_css_and_js_v1814_contracts(self) -> None:
        tokens = (REPO_ROOT / "aether_dl" / "ui" / "css" / "tokens_shell.css").read_text(encoding="utf-8")
        styles = (REPO_ROOT / "aether_dl" / "ui" / "styles.css").read_text(encoding="utf-8")
        self.assertIn(".glass-btn.primary:hover:not(:disabled)", tokens)
        self.assertIn(".glass-btn.disk-warn-cta:hover:not(:disabled)", tokens)
        # @media 980px and 860px must appear AFTER 1020px in styles.css
        idx_1020 = styles.find("@media (max-width: 1020px)")
        idx_980 = styles.find("@media (max-width: 980px)")
        idx_860 = styles.find("@media (max-width: 860px)")
        self.assertGreater(idx_980, idx_1020)
        self.assertGreater(idx_860, idx_980)

        # 100% -webkit-user-select parity across all CSS files
        for css_p in (
            REPO_ROOT / "aether_dl" / "ui" / "css" / "tokens_shell.css",
            REPO_ROOT / "aether_dl" / "ui" / "css" / "views_cards.css",
            REPO_ROOT / "aether_dl" / "ui" / "css" / "modals_telemetry_polish.css",
            REPO_ROOT / "aether_dl" / "ui" / "styles.css",
        ):
            txt = css_p.read_text(encoding="utf-8")
            std_cnt = len(re.findall(r"(?<!-)\buser-select\s*:", txt))
            wk_cnt = len(re.findall(r"-webkit-user-select\s*:", txt))
            self.assertEqual(std_cnt, wk_cnt, f"-webkit-user-select mismatch in {css_p.name}")


if __name__ == "__main__":
    unittest.main()
