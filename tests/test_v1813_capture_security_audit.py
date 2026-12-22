# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Comprehensive v1.8.13 security regression tests covering the external capture audit (H1, M1-M6, L1-L8)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import httpx

from aether_dl import net_utils
from aether_dl.bridge_pkg.capture_mixin import BridgeCaptureMixin
from aether_dl.capture import cdp_client, chromium_manager, js_loader, policy, session_manager, webkit_manager
from aether_dl.database import Database
from aether_dl.models import AppSettings
from aether_dl.quotas import QuotaTracker


class V1813CaptureSSRFAndPolicyTests(unittest.TestCase):
    def test_h1_internal_network_and_cross_site_token_urls_blocked(self) -> None:
        victim = "https://victim.example/file/123"
        for bad_url in (
            "http://127.0.0.1:9222/json/list/dl/x",
            "http://192.168.1.10/d/share/x.bin",
            "http://169.254.169.254/latest/meta-data/dl/x",
            "http://10.0.0.5/download/secret.zip",
            "http://172.16.0.12/files/dump.bin",
            "http://100.64.0.1/d/internal.bin",
            "http://[::1]:9222/dl/x",
            "http://[fc00::1]/d/x",
            "http://[fe80::1]/dl/x",
            "http://localhost:8080/dl/x",
            "http://2852039166/dl/meta",  # decimal IPv4 for 169.254.169.254
            "https://cdn1.attacker.com/f?token=abc",
        ):
            self.assertFalse(
                policy.is_preintercept_download_url(bad_url, victim),
                f"Expected preintercept False for {bad_url}",
            )
            self.assertFalse(
                policy.is_safe_subframe_preintercept_url(bad_url, victim, victim),
                f"Expected subframe False for {bad_url}",
            )

        # Response-stage classifier must also refuse internal/metadata targets from remote origins
        for internal_u in (
            "http://169.254.169.254/latest/meta-data/iam",
            "http://192.168.1.1/backup.bin",
            "http://127.0.0.1:9222/json/list",
        ):
            meta = policy.classify_cdp_response_download(
                internal_u,
                200,
                {"Content-Disposition": 'attachment; filename="x.bin"', "Content-Type": "application/octet-stream"},
                orig_url=victim,
            )
            self.assertFalse(meta["is_download"], f"Response classifier must block {internal_u}")

        # Legitimate same-site token & public CDN downloads remain allowed
        self.assertTrue(
            policy.is_preintercept_download_url("https://cdn1.victim.example/f?token=abc", victim)
        )
        self.assertTrue(
            policy.is_preintercept_download_url("https://cdn2.unknown-cdn.net/d/opaque99", victim)
        )

    def test_h1_is_internal_url_and_remote_redirect_guard(self) -> None:
        for internal in (
            "http://127.0.0.1/",
            "http://10.1.2.3/x",
            "http://172.16.5.4/x",
            "http://192.168.0.1/x",
            "http://169.254.169.254/latest/meta-data/",
            "http://100.64.0.1/x",
            "http://[::1]/x",
            "http://[fc00::1]/x",
            "http://[fe80::1]/x",
            "http://[::ffff:169.254.169.254]/x",
            "http://sub.localhost/x",
        ):
            self.assertTrue(net_utils.is_internal_url(internal), internal)

        for public in ("https://1.1.1.1/file.bin", "https://93.184.216.34/a.zip", "https://example.com/a"):
            self.assertFalse(net_utils.is_internal_url(public), public)

        kw: dict = {}
        net_utils._attach_remote_loopback_guard(kw, "https://public.example/file")
        guard = kw["event_hooks"]["request"][0]
        for bad_hop in ("http://169.254.169.254/latest/meta-data/", "http://192.168.1.10/secret", "http://127.0.0.1:9222/json"):
            with self.assertRaises(net_utils.LoopbackRedirectBlocked):
                guard(httpx.Request("GET", bad_hop))

    def test_h1_browser_download_will_begin_cancels_internal_ssrf(self) -> None:
        bridge = MagicMock()
        bridge.settings = AppSettings(download_dir=tempfile.gettempdir())
        mgr = chromium_manager.ChromiumCaptureManager(bridge)
        fake_ws = MagicMock()
        fake_ws._closed = False
        mgr._ws = fake_ws
        mgr._context = {"orig_url": "https://victim.example/page", "save_dir": tempfile.gettempdir()}
        mgr._on_cdp_event(
            "Browser.downloadWillBegin",
            {"guid": "g-ssrf-1", "url": "http://169.254.169.254/latest/meta-data/dl/x", "suggestedFilename": "meta.bin"},
        )
        fake_ws.send.assert_called_with("Browser.cancelDownload", {"guid": "g-ssrf-1"})
        self.assertNotIn("g-ssrf-1", mgr._live_downloads)

    def test_m4_data_blob_empty_base_and_webkit_subframe_attachment_blocked(self) -> None:
        self.assertTrue(policy.is_allowed_capture_navigation("about:blank", "https://victim.example/"))
        self.assertFalse(policy.is_allowed_capture_navigation("data:text/html,<h1>pwn</h1>", "https://victim.example/"))
        self.assertFalse(policy.is_allowed_capture_navigation("blob:https://victim.example/1234", "https://victim.example/"))
        self.assertFalse(policy.is_allowed_capture_navigation("https://evil.example/phish", "data:text/html,<h1>x</h1>"))
        self.assertFalse(policy.is_allowed_capture_navigation("https://evil.example/phish", ""))

        # WebKit RESPONSE policy: cross-origin subframe attachment & internal attachment must be ignored
        win = webkit_manager.AetherCaptureWindow.__new__(webkit_manager.AetherCaptureWindow)
        win._origin_url = "https://victim.example/file/1"
        win._unwrap_mode = False
        win._note_blocked_ad = MagicMock()
        win.current_uri = lambda: "https://victim.example/file/1"

        fake_wk = SimpleNamespace(
            PolicyDecisionType=SimpleNamespace(NAVIGATION_ACTION=1, RESPONSE=2),
            NavigationType=SimpleNamespace(OTHER=1, LINK_CLICKED=2),
        )
        for bad_uri, is_main in (
            ("https://evil-subframe.example/payload.exe", False),
            ("http://169.254.169.254/latest/meta-data/iam", True),
            ("data:text/html,<h1>x</h1>", True),
        ):
            dec = MagicMock()
            dec.is_main_frame_main_resource.return_value = is_main
            dec.is_mime_type_supported.return_value = bad_uri.startswith("data:")
            resp = MagicMock()
            resp.get_uri.return_value = bad_uri
            resp.get_mime_type.return_value = "text/html" if bad_uri.startswith("data:") else "application/octet-stream"
            resp.get_status_code.return_value = 200
            hdrs = MagicMock()
            hdrs.get_one.return_value = "" if bad_uri.startswith("data:") else 'attachment; filename="x.bin"'
            resp.get_http_headers.return_value = hdrs
            dec.get_response.return_value = resp
            with patch.object(webkit_manager, "_get_webkit", return_value=fake_wk):
                handled = win._on_decide_policy(None, dec, fake_wk.PolicyDecisionType.RESPONSE)
            self.assertTrue(handled, bad_uri)
            dec.ignore.assert_called_once()
            dec.download.assert_not_called()

    def test_l3_l4_same_host_family_blocks_cross_tld_and_bunkr_substring(self) -> None:
        self.assertFalse(policy._same_host_family("dropbox.com", "dropbox.xyz"))
        self.assertFalse(policy._same_host_family("a-bunkr.com", "c-bunkr.org"))
        self.assertFalse(policy._same_host_family("mycyberdrop.net", "evilcyberdrop.org"))
        self.assertFalse(policy._same_host_family("somehost.com", "somehost.xyz"))
        self.assertTrue(policy._same_host_family("bunkr.cr", "bunkr.si"))
        self.assertTrue(policy._same_host_family("dropbox.com", "dropboxusercontent.com"))

        node = shutil.which("node")
        if node:
            prelude = js_loader.load_capture_asset("domain_gate_prelude.js")
            script = (
                "(() => {\n"
                + prelude
                + "\nconsole.log(JSON.stringify({\n"
                + "  dropboxXyz: sameFamily('dropbox.com', 'dropbox.xyz'),\n"
                + "  bunkrSubstr: sameFamily('a-bunkr.com', 'c-bunkr.org'),\n"
                + "  bunkrReal: sameFamily('bunkr.cr', 'bunkr.si'),\n"
                + "  emptyBase: sameFamily('evil.example', '')\n"
                + "}));\n})();"
            )
            proc = subprocess.run([node, "-e", script], capture_output=True, text=True, check=True)
            res = json.loads(proc.stdout.strip())
            self.assertFalse(res["dropboxXyz"])
            self.assertFalse(res["bunkrSubstr"])
            self.assertTrue(res["bunkrReal"])
            self.assertFalse(res["emptyBase"])


class V1813CdpTrustAndFilesystemTests(unittest.TestCase):
    def test_m1_l1_cdp_websocket_rejects_bad_scheme_host_port_accept_and_oversized_frame(self) -> None:
        with self.assertRaises(ValueError):
            cdp_client._CdpWebSocket("wss://127.0.0.1:9222/devtools/browser/x")
        with self.assertRaises(ValueError):
            cdp_client._CdpWebSocket("ws://192.168.1.50:9222/devtools/browser/x")
        with self.assertRaises(ValueError):
            cdp_client._CdpWebSocket("ws://evil.example:9222/devtools/browser/x")
        with self.assertRaises(ValueError):
            cdp_client._CdpWebSocket("ws://127.0.0.1:9223/devtools/browser/x", expected_port=9222)

        # Fake local server returning bogus Sec-WebSocket-Accept -> must raise ConnectionError
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        port = srv.getsockname()[1]

        def _serve_bogus() -> None:
            try:
                conn, _ = srv.accept()
                conn.settimeout(2.0)
                conn.recv(4096)
                conn.sendall(
                    b"HTTP/1.1 101 Switching Protocols\r\n"
                    b"Upgrade: websocket\r\n"
                    b"Connection: Upgrade\r\n"
                    b"Sec-WebSocket-Accept: BOGUS_ACCEPT_TOKEN==\r\n\r\n"
                )
                time.sleep(0.1)
                conn.close()
            except Exception:
                pass

        t = threading.Thread(target=_serve_bogus, daemon=True)
        t.start()
        try:
            with self.assertRaises(ConnectionError):
                cdp_client._CdpWebSocket(f"ws://127.0.0.1:{port}/devtools/browser/fake", timeout=2.0)
        finally:
            t.join(timeout=2.0)
            srv.close()

        # Fake server with valid accept sending an oversized frame header -> must disconnect cleanly
        srv2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv2.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv2.bind(("127.0.0.1", 0))
        srv2.listen(4)
        port2 = srv2.getsockname()[1]
        disconnected = threading.Event()

        def _serve_huge_frame() -> None:
            try:
                conn, _ = srv2.accept()
                conn.settimeout(2.0)
                req = conn.recv(4096).decode("latin-1", "ignore")
                ws_key = ""
                for ln in req.split("\r\n"):
                    if ln.lower().startswith("sec-websocket-key:"):
                        ws_key = ln.split(":", 1)[1].strip()
                acc = base64.b64encode(
                    hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
                ).decode("ascii")
                conn.sendall(
                    (
                        "HTTP/1.1 101 Switching Protocols\r\n"
                        "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                        f"Sec-WebSocket-Accept: {acc}\r\n\r\n"
                    ).encode("ascii")
                )
                # Send a text frame header claiming 100 MiB payload (> 64 KiB cap)
                conn.sendall(bytes([0x81, 127]) + struct.pack("!Q", 100 * 1024 * 1024))
                time.sleep(0.2)
                conn.close()
            except Exception:
                pass

        t2 = threading.Thread(target=_serve_huge_frame, daemon=True)
        t2.start()
        try:
            ws = cdp_client._CdpWebSocket(
                f"ws://127.0.0.1:{port2}/devtools/browser/ok",
                on_disconnect=disconnected.set,
                timeout=2.0,
                max_frame_bytes=65536,
            )
            self.assertTrue(disconnected.wait(timeout=2.0))
            self.assertTrue(ws._closed)
        finally:
            t2.join(timeout=2.0)
            srv2.close()

    def test_m1_devtools_active_port_and_validate_ws_url(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            prof = Path(td)
            (prof / "DevToolsActivePort").write_text("45123\n/devtools/browser/abc-123\n", encoding="utf-8")
            self.assertEqual(cdp_client.read_devtools_active_port(prof), (45123, "/devtools/browser/abc-123"))
        self.assertEqual(
            cdp_client.validate_cdp_ws_url(
                "ws://127.0.0.1:45123/devtools/browser/abc-123",
                expected_port=45123,
                expected_path="/devtools/browser/abc-123",
            ),
            "ws://127.0.0.1:45123/devtools/browser/abc-123",
        )
        with self.assertRaises(ValueError):
            cdp_client.validate_cdp_ws_url(
                "ws://127.0.0.1:45123/devtools/browser/WRONG",
                expected_port=45123,
                expected_path="/devtools/browser/abc-123",
            )

    def test_m5_snap_and_fallback_capture_roots_create_staging_with_0700(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            snap_common = home / "snap" / "chromium" / "common"
            snap_common.mkdir(parents=True)
            with patch("sys.platform", "linux"), patch("pathlib.Path.home", return_value=home):
                root = chromium_manager.ChromiumCaptureManager._resolve_capture_root(
                    {"path": "/snap/bin/chromium", "kind": "native"}
                )
            self.assertEqual(root, snap_common / "aether-dl" / "chromium-capture")
            self.assertTrue((root / "staging").is_dir())
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE((root / "staging").stat().st_mode), 0o700)

    def test_l2_js_loader_blocks_path_traversal(self) -> None:
        for bad in ("../policy.py", "..\\policy.py", "/etc/passwd", "sub/file.js", ""):
            with self.assertRaises(ValueError):
                js_loader.load_capture_asset(bad)


class V1813CancelProbesAndLowHardeningTests(unittest.TestCase):
    def test_m2_cancel_active_session_aborts_live_webkit_download_and_prevents_enqueue(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bridge = MagicMock()
            bridge.settings = AppSettings(download_dir=td)
            csm = session_manager.CaptureSessionManager(None, bridge)
            part_file = Path(td) / ".aether-wk-cap1.aetherpart"
            part_file.write_bytes(b"partial")
            wk_dl = MagicMock()
            cap_state = {
                "id": "cap1",
                "session_seq": 1,
                "wk_dl": wk_dl,
                "orig_url": "https://host.example/file/1",
                "final_url": "https://cdn.host.example/d/file.zip",
                "save_dir": Path(td),
                "part_path": part_file,
                "target_path": Path(td) / "file.zip",
                "referer": "https://host.example/file/1",
                "proxy_url": "",
                "cancelled": False,
                "finished_early": False,
                "handoff_mode": "probing",
                "dl_item": None,
            }
            csm._session_seq = 1
            csm._live_downloads["cap1"] = cap_state

            with patch.object(csm, "_run_on_ui", side_effect=lambda fn: fn()):
                cancelled = csm.cancel_active_session()

            self.assertTrue(cancelled)
            self.assertTrue(cap_state["cancelled"])
            self.assertEqual(csm._live_downloads, {})
            self.assertEqual(csm._session_seq, 2)
            wk_dl.cancel.assert_called_once()
            self.assertFalse(part_file.exists())

            # In-flight probe thread resuming after cancel must NEVER probe or enqueue!
            with patch.object(session_manager, "_probe_with_optional_proxy") as probe_mock:
                csm._probe_and_route(cap_state, "a=b")
            probe_mock.assert_not_called()
            bridge.downloader.enqueue_items.assert_not_called()

    def test_m3_m6_malformed_and_forged_probe_results_handled_safely(self) -> None:
        # 1. Forged non-numeric x/y must NOT raise or dispatch clicks
        bridge = MagicMock()
        bridge.settings = AppSettings(download_dir=tempfile.gettempdir())
        cmgr = chromium_manager.ChromiumCaptureManager(bridge)
        fake_ws = MagicMock()
        fake_ws._closed = False
        cmgr._ws = fake_ws
        cmgr._session_seq = 5
        cmgr._primary_session_id = "sid-1"
        cmgr._current_url = "https://rapidgator.net/file/1"
        cmgr._context = {"orig_url": "https://rapidgator.net/file/1"}

        cmgr._handle_flow_probe_result(
            json.dumps({"state": "cdp_click", "x": "PWNED", "y": "zz", "url": "https://evil.example/"}),
            5,
        )
        cmgr._handle_flow_probe_result(
            json.dumps({"state": "cdp_click", "x": 999999, "y": -50}),
            5,
        )
        cmgr._handle_flow_probe_result(
            json.dumps({"state": "countdown", "seconds": "NaN"}),
            5,
        )
        fake_ws.call.assert_not_called()

        # 2. Extreme cooldown wait_seconds & forged host_key must be clamped and pinned to trusted host
        seen_cd: list[tuple[str, int]] = []
        bridge.on_capture_cooldown.side_effect = lambda _snap, hk, ws, _msg: seen_cd.append((hk, ws))
        cmgr._handle_flow_probe_result(
            json.dumps({"state": "cooldown", "host_key": "1fichier", "wait_seconds": 360_000_000, "message": "wait 99999h"}),
            5,
        )
        self.assertEqual(len(seen_cd), 1)
        self.assertEqual(seen_cd[0][0], "rapidgator")
        self.assertEqual(seen_cd[0][1], 30 * 86400)

        # 3. Quotas.set_cooldown also enforces central upper bound
        with tempfile.TemporaryDirectory() as td:
            db = Database(Path(td) / "q.db")
            try:
                qm = QuotaTracker(db)
                before = time.time()
                reset_at = qm.set_cooldown("rapidgator", 999_999_999, reason="test")
                self.assertLessEqual(reset_at - before, 30 * 86400 + 5)
            finally:
                db.close()

        # 4. BridgeCaptureMixin.on_capture_cooldown pins host_key to orig_url & clamps wait_seconds
        dummy_bridge = SimpleNamespace(
            _shutting_down=False,
            _proxy_mgr=None,
            window=None,
            settings=AppSettings(download_dir=tempfile.gettempdir()),
            _capture_rot_lock=threading.Lock(),
            _capture_cooled_routes={},
            _capture_rot_state={},
            _redact_bridge_error=lambda s: s,
            downloader=SimpleNamespace(quotas=MagicMock()),
            emit_event=MagicMock(),
            _emit_downloads_update=MagicMock(),
            _emit_grabber_update=MagicMock(),
            _select_capture_route=MagicMock(side_effect=RuntimeError("no proxy")),
        )
        BridgeCaptureMixin.on_capture_cooldown(
            dummy_bridge,
            {"orig_url": "https://rapidgator.net/file/123", "route_id": "direct"},
            "forged_host",
            999_999_999,
            "wait forever",
        )
        cd_args = dummy_bridge.downloader.quotas.set_cooldown.call_args
        self.assertEqual(cd_args[0][0], "rapidgator")
        self.assertEqual(cd_args[0][1], 30 * 86400)

    def test_m3_cdp_eval_isolated_uses_isolated_world_context(self) -> None:
        calls: list[tuple[str, dict]] = []

        class _FakeWs:
            def call(self, method: str, params: dict, **_kw):
                calls.append((method, dict(params)))
                if method == "Page.getFrameTree":
                    return {"frameTree": {"frame": {"id": "FRAME-MAIN"}}}
                if method == "Page.createIsolatedWorld":
                    return {"executionContextId": 42}
                if method == "Runtime.evaluate":
                    return {"result": {"value": '{"state":"idle"}'}}
                return {}

        res = cdp_client.cdp_eval_isolated(_FakeWs(), "sid-1", "1+1")
        self.assertEqual(res["result"]["value"], '{"state":"idle"}')
        self.assertEqual([c[0] for c in calls], ["Page.getFrameTree", "Page.createIsolatedWorld", "Runtime.evaluate"])
        self.assertEqual(calls[1][1]["frameId"], "FRAME-MAIN")
        self.assertEqual(calls[2][1]["contextId"], 42)

    def test_l5_anti_overlay_guard_locks_unwrap_mode_against_page_escalation(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node unavailable")
        guard = js_loader.load_capture_asset("anti_overlay_guard.js")
        harness = (
            "const openCalls = [];\n"
            "globalThis.window = globalThis;\n"
            "globalThis.location = { href: 'https://victim.example/f/1', hostname: 'victim.example' };\n"
            "globalThis.document = { readyState: 'complete', documentElement: { setAttribute() {} }, querySelector: () => null, querySelectorAll: () => [], addEventListener() {} };\n"
            "globalThis.MutationObserver = class { observe() {} disconnect() {} };\n"
            "globalThis.setInterval = () => 1;\n"
            "globalThis.clearInterval = () => {};\n"
            "globalThis.open = (u) => { openCalls.push(u); return {}; };\n"
            "window.__aetherUnwrapMode = false;\n"
            + guard
            + "\nwindow.__aetherUnwrapMode = true;\n"
            + "const res = window.open('https://unrelated-ad-popup.example/landing');\n"
            + "console.log(JSON.stringify({ unwrapFlag: window.__aetherUnwrapMode, blocked: res === null, openCalls }));\n"
        )
        proc = subprocess.run([node, "-e", harness], capture_output=True, text=True, check=True)
        out = json.loads(proc.stdout.strip())
        self.assertFalse(out["unwrapFlag"])
        self.assertTrue(out["blocked"])
        self.assertEqual(out["openCalls"], [])

    def test_l6_l7_l8_unwrapped_stale_window_timer_ui_marshal_and_create_returns_none(self) -> None:
        bridge = MagicMock()
        csm = session_manager.CaptureSessionManager(None, bridge)
        win_old = MagicMock()
        win_new = MagicMock()
        csm._window = win_new
        # L6: stale window unwrap callback must be ignored
        csm._on_unwrapped_url("https://gofile.io/d/stale", source_window=win_old)
        bridge.on_capture_unwrapped.assert_not_called()

        # L7: non-GLib timer fallback marshals through _run_on_ui
        ui_ran = threading.Event()
        called_via_ui = [False]
        def _fake_ui(fn):
            called_via_ui[0] = True
            fn()
            ui_ran.set()
        with patch.object(session_manager, "_get_glib", return_value=None), patch.object(csm, "_run_on_ui", side_effect=_fake_ui):
            handle = csm._schedule_timer_ms(10, lambda: False, repeat=False)
            self.assertTrue(ui_ran.wait(timeout=2.0))
            csm._cancel_timer_handle(handle)
        self.assertTrue(called_via_ui[0])

        # L8: _on_create_popup must return None (WebKitWebView::create returns nullable GtkWidget*)
        win = webkit_manager.AetherCaptureWindow.__new__(webkit_manager.AetherCaptureWindow)
        win._origin_url = "https://victim.example/f/1"
        win._unwrap_mode = False
        win._note_blocked_ad = MagicMock()
        win.webview = MagicMock()
        win.current_uri = lambda: "https://victim.example/f/1"
        nav_act = MagicMock()
        nav_act.get_request.return_value.get_uri.return_value = "https://popads.net/ad"
        self.assertIsNone(win._on_create_popup(None, nav_act))


if __name__ == "__main__":
    unittest.main()
