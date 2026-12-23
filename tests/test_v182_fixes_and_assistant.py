# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""v1.8.2 regression tests: Windows qBittorrent PE probe & STA freeze fix, Linux --headless=new capture,
verified pre-intercept live HTML fallback (fileq.net), dynamic Flow Assistant scoring & live UI status pill."""

from __future__ import annotations

import http.server
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

try:
    import gi

    gi.require_version("JavaScriptCore", "6.0")
    from gi.repository import JavaScriptCore as JSC
except Exception:
    JSC = None

from aether_dl.bridge import Bridge
from aether_dl.capture.js_loader import FLOW_ASSISTANT_PROBE_JS
from aether_dl.database import Database
from aether_dl.downloader import DownloadManager
from aether_dl.models import AppSettings, DownloadItem
from aether_dl.torrents import discovery as bt_disc
from aether_dl.torrents import qbittorrent as qb_mod
from aether_dl.web_capture import ChromiumCaptureManager, is_preintercept_bypassed
from aether_dl.win_window import WinAetherWindow
from tests.test_v172_out_of_box_routing_capture_and_extract import (
    _MockCdpServer,
    _V172_JSC_DOM_SHIM,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestV182WindowsQbittorrentAndUiFreezeFixes(unittest.TestCase):
    """Bug #1 (Windows qBittorrent --version popup) & Bug #2 (Windows 30s STA evaluate_js freeze)."""

    def test_windows_qbittorrent_gui_never_spawns_version_subprocess_and_omits_webui_port_flag(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aether_v182_qb_") as tmp:
            fake_gui_exe = Path(tmp) / "qbittorrent.exe"
            fake_gui_exe.write_bytes(b"MZ")
            fake_nox_exe = Path(tmp) / "qbittorrent-nox.exe"
            fake_nox_exe.write_bytes(b"MZ")

            with bt_disc._VERSION_CACHE_LOCK:
                bt_disc._BINARY_VERSION_CACHE.clear()

            # 1. Desktop qbittorrent.exe on Windows must NEVER call subprocess.run(..., "--version")
            with (
                patch.object(bt_disc.os, "name", "nt"),
                patch.object(bt_disc, "_find_qbittorrent_binary", return_value=str(fake_gui_exe)),
                patch.object(bt_disc, "_read_windows_pe_file_version", return_value="5.0.3") as pe_mock,
                patch.object(bt_disc.subprocess, "run", side_effect=AssertionError("Must never spawn qbittorrent.exe --version")),
            ):
                ver = bt_disc._probe_binary_version(["qbittorrent-nox", "--version"])
                self.assertEqual(ver, "5.0.3")
                pe_mock.assert_called_once_with(str(fake_gui_exe))

            # Fallback to "Installed" if PE metadata is unavailable, still with ZERO subprocess spawns
            with bt_disc._VERSION_CACHE_LOCK:
                bt_disc._BINARY_VERSION_CACHE.clear()
            with (
                patch.object(bt_disc.os, "name", "nt"),
                patch.object(bt_disc, "_find_qbittorrent_binary", return_value=str(fake_gui_exe)),
                patch.object(bt_disc, "_read_windows_pe_file_version", return_value=None),
                patch.object(bt_disc.subprocess, "run", side_effect=AssertionError("Must never spawn qbittorrent.exe --version")),
            ):
                self.assertEqual(bt_disc._probe_binary_version(["qbittorrent-nox", "--version"]), "Installed")

            # 2. Headless qbittorrent-nox.exe still probes via CLI --version normally
            with bt_disc._VERSION_CACHE_LOCK:
                bt_disc._BINARY_VERSION_CACHE.clear()
            fake_res = MagicMock(stdout="qBittorrent v5.0.2\n", stderr="")
            with (
                patch.object(bt_disc.os, "name", "nt"),
                patch.object(bt_disc, "_find_qbittorrent_binary", return_value=str(fake_nox_exe)),
                patch.object(bt_disc.subprocess, "run", return_value=fake_res) as run_mock,
            ):
                self.assertEqual(bt_disc._probe_binary_version(["qbittorrent-nox", "--version"]), "5.0.2")
                run_mock.assert_called_once()

            # 3. Launching desktop qbittorrent.exe must NOT pass --webui-port= (only qbittorrent-nox accepts it)
            spawned_cmds: list[list[str]] = []

            class _FakeProc:
                def poll(self) -> None:
                    return None

                def terminate(self) -> None:
                    return None

                def wait(self, timeout: float = 1.0) -> int:
                    return 0

            class _FakeClient:
                def __enter__(self) -> "_FakeClient":
                    return self

                def __exit__(self, *_a: object) -> bool:
                    return False

                def get(self, _url: str) -> Any:
                    return MagicMock(status_code=200)

                def post(self, _url: str, **_kw: Any) -> Any:
                    return MagicMock(status_code=200, text="Ok.")

            def _cap_popen(cmd: list[str], **_kw: Any) -> _FakeProc:
                spawned_cmds.append(list(cmd))
                return _FakeProc()

            daemon = qb_mod.QBittorrentRpcManager()
            try:
                with (
                    patch.object(qb_mod, "_find_qbittorrent_binary", return_value=str(fake_gui_exe)),
                    patch.object(qb_mod.subprocess, "Popen", side_effect=_cap_popen),
                    patch.object(daemon, "_rpc_client", return_value=_FakeClient()),
                ):
                    daemon.ensure_running()
                self.assertEqual(len(spawned_cmds), 1)
                self.assertIn("--no-splash", spawned_cmds[0])
                self.assertFalse(any(arg.startswith("--webui-port=") for arg in spawned_cmds[0]), spawned_cmds[0])
                self.assertFalse(any(arg == "--confirm-legal-notice" for arg in spawned_cmds[0]))
            finally:
                daemon.shutdown()

    def test_win_window_lifecycle_callbacks_dispatch_async_and_eval_js_prefers_run_js(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aether_v182_win_") as tmp:
            db = Database(Path(tmp) / "win.db")
            win = WinAetherWindow(db=db, start_background_services=True)
            try:
                caller_tid = threading.get_ident()
                eval_tids: list[int] = []
                run_js_calls: list[str] = []
                ev_done = threading.Event()

                class _RealLikePyWebViewWindow:
                    def run_js(self, code: str) -> None:
                        eval_tids.append(threading.get_ident())
                        run_js_calls.append(code)
                        if "__aetherSetMaximizedState" in code:
                            ev_done.set()

                    def evaluate_js(self, _code: str) -> None:
                        raise AssertionError("Should prefer non-blocking run_js when available")

                win._wv_window = _RealLikePyWebViewWindow()
                # Simulate WinForms STA callbacks firing on caller_tid
                win._on_before_load()
                win._on_loaded()
                win._on_maximized_event()
                win._on_restored_event()

                self.assertTrue(ev_done.wait(timeout=2.0), "Async UI dispatcher did not execute JS sync")
                self.assertTrue(len(run_js_calls) >= 2)
                # Every JS execution MUST run on the background UI dispatch thread, NEVER synchronously on the STA callback thread
                self.assertTrue(all(tid != caller_tid for tid in eval_tids), f"STA thread {caller_tid} saw {eval_tids}")
            finally:
                win._shutdown_resources()

    def test_bridge_init_runs_environment_probes_in_parallel(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aether_v182_init_") as tmp:
            db = Database(Path(tmp) / "init.db")
            settings = AppSettings(download_dir=tmp, notifications=False)
            dm = DownloadManager(db, settings)
            fake_win = MagicMock()
            bridge = Bridge(fake_win, db, dm, settings)
            try:
                entered = threading.Barrier(3, timeout=2.0)

                def _slow_bt(_pref: str) -> dict[str, Any]:
                    entered.wait()
                    return {"active_engine": "none", "engines": []}

                def _slow_cap(_pref: str) -> dict[str, Any]:
                    entered.wait()
                    return {"active_browser": "webkit", "browsers": []}

                def _slow_pkgs() -> dict[str, str | None]:
                    entered.wait()
                    return {"httpx": "0.28.0"}

                with (
                    patch("aether_dl.bridge.detect_torrent_engines", side_effect=_slow_bt),
                    patch("aether_dl.bridge.get_engine_status", return_value=[]),
                    patch("aether_dl.bridge.detect_capture_browsers", side_effect=_slow_cap),
                    patch("aether_dl.bridge.get_installed_versions", side_effect=_slow_pkgs),
                ):
                    res = bridge._build_init_payload()
                self.assertEqual(res["installed_packages"], {"httpx": "0.28.0"})
                self.assertEqual(res["capture_browsers"]["active_browser"], "webkit")
            finally:
                bridge.shutdown()
                dm.shutdown()
                db.close()


class TestV182LinuxHeadlessCaptureAndVerifiedPreintercept(unittest.TestCase):
    """Bug #3 (Linux invisible --headless=new capture) & Bug #4 (1st-attempt fileq HTML fallback)."""

    @unittest.skipIf(sys.platform == "win32", "Linux headless Chromium capture test")
    def test_linux_chromium_hidden_launch_uses_headless_new_and_promotes_visible_on_human_gate(self) -> None:
        import aether_dl.web_capture as wc_mod

        with tempfile.TemporaryDirectory(prefix="aether_v182_linux_cap_") as tmp_s:
            tmp = Path(tmp_s)
            bridge = MagicMock()
            bridge.settings = AppSettings(download_dir=str(tmp), capture_auto_advance=True)
            bridge.downloader = MagicMock()
            emitted: list[tuple[str, Any]] = []
            bridge.emit_event.side_effect = lambda name, payload: emitted.append((name, payload))

            sock1 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock1.bind(("127.0.0.1", 0))
            port1 = int(sock1.getsockname()[1])
            sock1.close()

            sock2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock2.bind(("127.0.0.1", 0))
            port2 = int(sock2.getsockname()[1])
            sock2.close()

            cdp1 = _MockCdpServer(port1)
            cdp2 = _MockCdpServer(port2)

            spawned_cmds: list[list[str]] = []
            ports_iter = iter([port1, port2])

            def _fake_popen(cmd: list[str], **_kw: Any) -> Any:
                spawned_cmds.append(list(cmd))
                p = MagicMock()
                p.poll.return_value = None
                p.pid = 42420 + len(spawned_cmds)
                return p

            mgr = ChromiumCaptureManager(bridge)
            try:
                with (
                    patch.object(wc_mod, "_chromium_capture_root", return_value=tmp / "cap_root"),
                    patch.object(wc_mod, "_free_local_port", side_effect=lambda: next(ports_iter)),
                    patch.object(wc_mod.subprocess, "Popen", side_effect=_fake_popen),
                    patch.object(mgr, "_start_flow_assistant"),
                ):
                    mgr.open_url(
                        "https://fileq.net/13x2ajgtsjhe",
                        {"id": "chrome", "short_name": "Chrome", "kind": "native", "command": ["/usr/bin/google-chrome-stable"]},
                        save_dir=str(tmp),
                        hidden_first=True,
                    )
                    self.assertEqual(len(spawned_cmds), 1)
                    self.assertIn("--headless=new", spawned_cmds[0])
                    self.assertNotIn("--window-position=-2400,-2400", spawned_cmds[0])
                    self.assertTrue(mgr._headless_mode)
                    self.assertTrue(mgr._window_hidden)
                    # UA override must strip HeadlessChrome
                    ua_calls = [c for c in cdp1.calls if c["method"] == "Emulation.setUserAgentOverride"]
                    self.assertTrue(ua_calls)
                    self.assertNotIn("HeadlessChrome", ua_calls[0]["params"]["userAgent"])
                    # Status event emitted active=True, hidden=True
                    status_evs = [p for n, p in emitted if n == "capture_assistant_status"]
                    self.assertTrue(any(ev.get("active") and ev.get("hidden") and ev.get("host") == "fileq.net" for ev in status_evs))

                    # Human gate triggers promotion: closes headless and launches visible --app WITHOUT --headless=new!
                    seq = mgr._session_seq
                    mgr._handle_flow_probe_result(
                        json.dumps({"state": "human_gate", "reason": "turnstile_widget", "url": "https://fileq.net/13x2ajgtsjhe"}),
                        seq,
                        session_id=mgr._primary_session_id,
                    )
                    self.assertEqual(len(spawned_cmds), 2)
                    self.assertNotIn("--headless=new", spawned_cmds[1])
                    self.assertIn("--app=about:blank", spawned_cmds[1])
                    self.assertFalse(mgr._headless_mode)
                    self.assertFalse(mgr._window_hidden)
            finally:
                mgr.shutdown()
                cdp1.close()
                cdp2.close()

    def test_bridge_capture_open_url_preserves_hidden_first_when_retrying_captured_item(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aether_v182_br_") as tmp:
            db = Database(Path(tmp) / "br.db")
            settings = AppSettings(download_dir=tmp, notifications=False, capture_auto_advance=True)
            dm = DownloadManager(db, settings)
            failed_it = DownloadItem(
                url="https://fileq.net/13x2ajgtsjhe",
                resolved_url="https://fs3.fileq.net/d/tok/G-RJ01555449-OB.rar",
                filename="G-RJ01555449-OB.rar",
                save_dir=tmp,
                engine="http",
                quality_label="Captured",
                status="failed",
                error="Host returned a webpage instead of the file",
            )
            dm._items[failed_it.id] = failed_it
            db.upsert_download(failed_it)

            opened_kwargs: list[dict[str, Any]] = []
            fake_win = MagicMock()
            fake_win.run_on_main_thread.side_effect = lambda fn: fn()
            fake_win.open_capture_window.side_effect = lambda _u, **kw: opened_kwargs.append(kw)

            bridge = Bridge(fake_win, db, dm, settings)
            try:
                bridge.handle_message(
                    json.dumps(
                        {
                            "reqId": "r1",
                            "action": "capture_open_url",
                            "payload": {
                                "url": "https://fileq.net/13x2ajgtsjhe",
                                "download_id": failed_it.id,
                                "hidden_first": True,
                            },
                        }
                    )
                )
                self.assertEqual(len(opened_kwargs), 1)
                # Exact-URL bypass marks ONLY the failed resolved URL so fresh s2.fileq.net tokens still pre-intercept!
                self.assertFalse(opened_kwargs[0]["skip_preintercept"])
                self.assertTrue(opened_kwargs[0]["hidden_first"])
                from aether_dl.capture.policy import is_preintercept_bypassed
                self.assertTrue(is_preintercept_bypassed("https://fs3.fileq.net/d/tok/G-RJ01555449-OB.rar"))
                self.assertFalse(is_preintercept_bypassed("https://s2.fileq.net/d/newtok/G-RJ01555449-OB.rar"))
            finally:
                bridge.shutdown()
                dm.shutdown()
                db.close()

    def test_verified_preintercept_binary_virgin_get_and_html_live_fallback_on_first_attempt(self) -> None:
        payload = b"RAR5_VERIFIED_BINARY_STREAM_" * 1024
        counts = {"head": 0, "bin_get": 0, "html_get": 0}
        clk = threading.Lock()

        class _Server(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_a: object) -> None:
                return

            def do_HEAD(self) -> None:
                with clk:
                    counts["head"] += 1
                self.send_response(405)
                self.end_headers()

            def do_GET(self) -> None:
                if self.path.startswith("/fileq-html-gate/"):
                    with clk:
                        counts["html_get"] += 1
                    body = b"<html><body>Please verify in browser</body></html>"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                with clk:
                    counts["bin_get"] += 1
                    hit = counts["bin_get"]
                if hit > 1:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Disposition", 'attachment; filename="G-RJ01555449-OB.rar"')
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Server)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        with tempfile.TemporaryDirectory(prefix="aether_v182_pre_") as tmp:
            db = Database(Path(tmp) / "pre.db")
            dm = DownloadManager(db, AppSettings(download_dir=tmp, notifications=False, auto_extract=False))
            bridge = MagicMock()
            bridge.settings = dm.settings
            bridge.downloader = dm
            cmgr = ChromiumCaptureManager(bridge)
            fake_ws = MagicMock()
            fake_ws._closed = False
            fake_ws.call.return_value = {"cookies": []}
            cmgr._ws = fake_ws
            try:
                # Case 1: HTML response (like fileq.net) -> resumes Fetch.continueRequest, ZERO failed cards left behind!
                html_url = f"http://127.0.0.1:{port}/fileq-html-gate/G-RJ01555449-OB.rar"
                cmgr._session_seq = 1
                cmgr._preintercept_claimed = True
                snap1 = (
                    {"orig_url": "https://fileq.example/13x2ajgtsjhe", "save_dir": tmp, "grabbed_id": "g1", "replace_download_id": ""},
                    "https://fileq.example/13x2ajgtsjhe",
                    "Mozilla/5.0",
                    1,
                )
                with patch.object(cmgr, "_start_flow_assistant"):
                    cmgr._handle_preintercept_download(html_url, {}, session_snapshot=snap1, request_id="req-html-1")

                fake_ws.send.assert_called_with("Fetch.continueRequest", {"requestId": "req-html-1"})
                self.assertFalse(cmgr._preintercept_claimed)
                # Only the exact HTML gate URL is bypassed — orig_url and final CDN download URLs remain eligible!
                self.assertTrue(is_preintercept_bypassed(html_url))
                self.assertFalse(is_preintercept_bypassed("https://fileq.example/13x2ajgtsjhe"))
                self.assertFalse(is_preintercept_bypassed("https://fs3.fileq.example/d/tok/G-RJ01555449-OB.rar"))
                bridge.on_capture_completed.assert_not_called()
                # Crucially: zero failed placeholder items remain in DownloadManager or DB!
                self.assertEqual(dm.get_snapshot()["downloads"], [])

                # Case 2: Binary virgin single-use stream -> confirms OK, aborts paused Chrome request, 0 HEAD, 1 GET!
                fake_ws.send.reset_mock()
                bin_url = f"http://127.0.0.1:{port}/virgin-bin/G-RJ01555449-OB.rar"
                cmgr._session_seq = 2
                cmgr._preintercept_claimed = True
                snap2 = (
                    {"orig_url": "https://virginhost.example/file/1", "save_dir": tmp, "grabbed_id": "g2", "replace_download_id": ""},
                    "https://virginhost.example/file/1",
                    "Mozilla/5.0",
                    2,
                )
                with patch.object(cmgr, "close_window"):
                    cmgr._handle_preintercept_download(bin_url, {}, session_snapshot=snap2, request_id="req-bin-2")

                fake_ws.send.assert_called_with("Fetch.failRequest", {"requestId": "req-bin-2", "errorReason": "Aborted"})
                bridge.on_capture_completed.assert_called_once_with("g2", "")

                deadline = time.monotonic() + 5.0
                row = None
                while time.monotonic() < deadline:
                    dls = dm.get_snapshot()["downloads"]
                    if dls and dls[0]["status"] in ("completed", "failed"):
                        row = dls[0]
                        break
                    time.sleep(0.05)
                assert row is not None
                self.assertEqual(row["status"], "completed")
                self.assertEqual(counts["head"], 0)
                self.assertEqual(counts["bin_get"], 1)
                self.assertEqual((Path(tmp) / "G-RJ01555449-OB.rar").read_bytes(), payload)
            finally:
                cmgr.shutdown()
                dm.shutdown()
                db.close()
                srv.shutdown()
                srv.server_close()


@unittest.skipIf(JSC is None, "JavaScriptCore 6.0 required")
class TestV182DynamicFlowAssistantAndUiStatusPillJsc(unittest.TestCase):
    """Bug #5 (Dynamic unknown-hoster Flow Assistant) & UX #6 (Live Capture Assistant UI status pill)."""

    def test_dynamic_flow_assistant_scoring_unknown_hosters_spa_and_strict_captcha_bailout(self) -> None:
        assert JSC is not None
        ctx = JSC.Context.new()
        ctx.evaluate(_V172_JSC_DOM_SHIM, -1)

        # 1. Fileq-like HTML WITH Cloudflare Turnstile -> MUST halt immediately with 0 clicks!
        ctx.evaluate(
            r"""
            __clickedElements = [];
            location.href = "https://fileq.net/13x2ajgtsjhe";
            location.hostname = "fileq.net";
            document.body.innerHTML = `
              <form name="F1" method="POST" action="">
                <input type="hidden" name="op" value="download2">
                <button id="downloadbtn" class="btn btn-gradient-upload download-btn">Download</button>
                <div class="cf-turnstile" data-sitekey="0x4AAAA"></div>
              </form>
            `;
            """,
            -1,
        )
        r_gate = json.loads(ctx.evaluate(FLOW_ASSISTANT_PROBE_JS, -1).to_string())
        self.assertEqual(r_gate["state"], "human_gate")
        self.assertEqual(ctx.evaluate("__clickedElements.length", -1).to_int32(), 0)

        # 2. Unknown host with btn-gradient-upload class (NO captcha) -> countdown -> enabled click!
        ctx.evaluate(
            r"""
            __clickedElements = [];
            location.href = "https://mysterybox.io/abc123";
            location.hostname = "mysterybox.io";
            document.body.innerHTML = `
              <form method="POST" action="">
                <input type="hidden" name="file_id" value="abc123">
                <a class="btn-pro" href="/premium">High Speed Premium Download</a>
                <a href="/report_file?id=abc123">Report</a>
                <button id="dlbtn" class="btn btn-gradient-upload" disabled>Wait <span id="seconds">6</span>s</button>
              </form>
            `;
            """,
            -1,
        )
        r_cd = json.loads(ctx.evaluate(FLOW_ASSISTANT_PROBE_JS, -1).to_string())
        self.assertEqual(r_cd["state"], "countdown")
        self.assertEqual(r_cd["seconds"], 6)

        ctx.evaluate(
            r"""
            const b = document.querySelector('#dlbtn');
            b.disabled = false;
            b.removeAttribute('disabled');
            b.innerHTML = 'Create Download Link';
            """,
            -1,
        )
        r_step1 = json.loads(ctx.evaluate(FLOW_ASSISTANT_PROBE_JS, -1).to_string())
        self.assertEqual(r_step1["state"], "clicked")
        self.assertEqual(ctx.evaluate("window.__aetherLastClickedEl.id", -1).to_string(), "dlbtn")

        # 3. Same SPA button mutates in-place to Step 2 ("Click here to download") -> MUST advance Step 2!
        ctx.evaluate(r"""document.querySelector('#dlbtn').innerHTML = 'Click here to download';""", -1)
        r_step2 = json.loads(ctx.evaluate(FLOW_ASSISTANT_PROBE_JS, -1).to_string())
        self.assertEqual(r_step2["state"], "clicked")

        # Unchanged Step 2 button on next tick -> already_clicked (zero infinite re-click loops!)
        r_dup = json.loads(ctx.evaluate(FLOW_ASSISTANT_PROBE_JS, -1).to_string())
        self.assertEqual(r_dup["state"], "already_clicked")

        # 3b. Active countdown with an enabled non-direct Download button MUST wait, and "Downloading..."/"Download App" MUST NOT be clicked!
        ctx.evaluate(
            r"""
            __clickedElements = [];
            location.href = "https://timerhost.example/f/42";
            location.hostname = "timerhost.example";
            document.body.innerHTML = `
              <main>
                <div id="countdown">Wait 9s</div>
                <button id="not-ready" class="download-btn">Download</button>
                <a id="app-promo" href="/get-app">Download App</a>
              </main>
            `;
            """,
            -1,
        )
        r_wait = json.loads(ctx.evaluate(FLOW_ASSISTANT_PROBE_JS, -1).to_string())
        self.assertEqual(r_wait["state"], "countdown")
        self.assertEqual(r_wait["seconds"], 9)

        ctx.evaluate(
            r"""
            document.body.innerHTML = `
              <main>
                <button id="busy-btn" class="download-btn">Downloading...</button>
                <a id="app-promo" href="/get-app">Download App</a>
              </main>
            `;
            """,
            -1,
        )
        r_busy = json.loads(ctx.evaluate(FLOW_ASSISTANT_PROBE_JS, -1).to_string())
        self.assertEqual(r_busy["state"], "in_progress")
        self.assertEqual(ctx.evaluate("__clickedElements.length", -1).to_int32(), 0)

        # 4. Localized German unknown hoster ("Herunterladen") with external storage .rar link
        ctx.evaluate(
            r"""
            __clickedElements = [];
            location.href = "https://dateishare.de/f/99";
            location.hostname = "dateishare.de";
            document.body.innerHTML = `
              <main>
                <a id="upsell" href="/upgrade">Turbo VIP Herunterladen</a>
                <a id="real-de" href="https://node7.storage-mirror.net/files/paket.rar">Herunterladen</a>
              </main>
            `;
            """,
            -1,
        )
        r_de = json.loads(ctx.evaluate(FLOW_ASSISTANT_PROBE_JS, -1).to_string())
        self.assertEqual(r_de["state"], "clicked")
        self.assertEqual(ctx.evaluate("window.__aetherLastClickedEl.id", -1).to_string(), "real-de")

    def test_capture_assistant_status_pill_ui_lifecycle_and_rpcs(self) -> None:
        assert JSC is not None
        ctx = JSC.Context.new()
        en_js = (REPO_ROOT / "aether_dl" / "ui" / "i18n" / "en.js").read_text(encoding="utf-8")
        core_js = (REPO_ROOT / "aether_dl" / "ui" / "js" / "core_state.js").read_text(encoding="utf-8")
        harness = r"""
        var window = globalThis;
        var __sentMessages = [];
        window.webkit = {
          messageHandlers: {
            aether: { postMessage: function (m) { __sentMessages.push(JSON.parse(m)); } }
          }
        };
        function makeEl(id, cls) {
          var set = new Set((cls || '').split(/\s+/).filter(Boolean));
          return {
            id: id,
            textContent: '',
            classList: {
              add: function (c) { set.add(c); },
              remove: function (c) { set.delete(c); },
              contains: function (c) { return set.has(c); },
              toggle: function (c, force) {
                if (force === undefined) { if (set.has(c)) set.delete(c); else set.add(c); }
                else if (force) set.add(c); else set.delete(c);
              }
            }
          };
        }
        var __els = {
          '#capture-assistant-pill': makeEl('capture-assistant-pill', 'capture-assistant-pill glass-pill hidden'),
          '#capture-assistant-text': makeEl('capture-assistant-text', 'cap-pill-label'),
          '#btn-cap-pill-show': makeEl('btn-cap-pill-show', 'cap-pill-btn'),
          '#btn-cap-pill-cancel': makeEl('btn-cap-pill-cancel', 'cap-pill-close'),
        };
        var document = {
          documentElement: { dataset: {}, getAttribute: function(){return 'dark';}, setAttribute: function(){} },
          querySelector: function (sel) { return __els[sel] || null; },
          querySelectorAll: function () { return []; }
        };
        var navigator = { language: 'en-US' };
        """
        ctx.evaluate(harness, -1)
        ctx.evaluate(en_js, -1)
        ctx.evaluate(core_js, -1)
        ctx.evaluate(
            r"""
            window.AetherUI.t = function (key, fallback, vars) {
              var dict = (window.__AETHER_I18N_DATA && window.__AETHER_I18N_DATA.en) || {};
              var s = dict[key] || fallback || key;
              if (vars) {
                Object.keys(vars).forEach(function (k) {
                  s = s.replace(new RegExp('\\{' + k + '\\}', 'g'), String(vars[k]));
                });
              }
              return s;
            };
            """,
            -1,
        )

        # 1. Background countdown -> visible pill, Show button visible, countdown text formatted
        res1 = json.loads(
            ctx.evaluate(
                r"""
                (() => {
                  const UI = window.AetherUI;
                  UI.state.captureAssistant = { active: true, hidden: true, phase: 'countdown', host: 'fileq.net', seconds: 7 };
                  UI.renderCaptureAssistantPill();
                  return JSON.stringify({
                    pillHidden: __els['#capture-assistant-pill'].classList.contains('hidden'),
                    showHidden: __els['#btn-cap-pill-show'].classList.contains('hidden'),
                    humanGate: __els['#capture-assistant-pill'].classList.contains('is-human-gate'),
                    text: __els['#capture-assistant-text'].textContent
                  });
                })()
                """,
                -1,
            ).to_string()
        )
        self.assertFalse(res1["pillHidden"])
        self.assertFalse(res1["showHidden"])
        self.assertFalse(res1["humanGate"])
        self.assertEqual(res1["text"], "Continuing in 7s • fileq.net")

        # 2. Human gate -> warm warning state & Show button hidden (browser already revealed)
        res2 = json.loads(
            ctx.evaluate(
                r"""
                (() => {
                  const UI = window.AetherUI;
                  UI.state.captureAssistant = { active: true, hidden: false, phase: 'human_gate', host: 'fileq.net', seconds: 0 };
                  UI.renderCaptureAssistantPill();
                  return JSON.stringify({
                    pillHidden: __els['#capture-assistant-pill'].classList.contains('hidden'),
                    showHidden: __els['#btn-cap-pill-show'].classList.contains('hidden'),
                    humanGate: __els['#capture-assistant-pill'].classList.contains('is-human-gate'),
                    text: __els['#capture-assistant-text'].textContent
                  });
                })()
                """,
                -1,
            ).to_string()
        )
        self.assertFalse(res2["pillHidden"])
        self.assertTrue(res2["showHidden"])
        self.assertTrue(res2["humanGate"])
        self.assertEqual(res2["text"], "Verification Needed • fileq.net")

        # 3. Idle -> pill hides cleanly
        res3 = json.loads(
            ctx.evaluate(
                r"""
                (() => {
                  const UI = window.AetherUI;
                  UI.state.captureAssistant = { active: false, hidden: false, phase: 'idle', host: '', seconds: 0 };
                  UI.renderCaptureAssistantPill();
                  return JSON.stringify({
                    pillHidden: __els['#capture-assistant-pill'].classList.contains('hidden'),
                    humanGate: __els['#capture-assistant-pill'].classList.contains('is-human-gate')
                  });
                })()
                """,
                -1,
            ).to_string()
        )
        self.assertTrue(res3["pillHidden"])
        self.assertFalse(res3["humanGate"])


if __name__ == "__main__":
    unittest.main()
