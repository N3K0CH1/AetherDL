# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Cross-platform unit tests for v1.7+ GLib-free Bridge, Windows Edge/Chrome CDP Capture,
PyInstaller frozen/Windows Updater, Link Analyzer, and Dual-OS GitHub Actions workflows."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import aether_dl.bridge as bridge_mod
import aether_dl.host_resolvers as hr_mod
import aether_dl.link_analyzer as la_mod
import aether_dl.updater as upd_mod
import aether_dl.web_capture as wc_mod
from aether_dl.bridge import Bridge
from aether_dl.models import DownloadItem
from tests.helpers import managed_download_manager

ROOT = Path(__file__).resolve().parent.parent
EXPECTED_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
EXPECTED_CREATE_NEW_PROCESS_GROUP = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)


class _WinStubWindow:
    """Minimal Windows WebView2 window stub with `run_on_main_thread` and zero GTK dependencies."""

    def __init__(self) -> None:
        self.ui_calls: list[str] = []
        self.evaluated_js: list[str] = []
        self.minimized = 0
        self.maximized_toggles = 0
        self.moves = 0
        self.closed = 0
        self.clipboard_mon_states: list[bool] = []
        self._is_maximized = False
        self._is_fullscreen = False
        self._is_tiled = False
        self._view_lock = threading.Lock()
        self._pending_view = ""
        self._pending_toasts: list[dict[str, Any]] = []
        self._ui_initialized = False

    def run_on_main_thread(self, fn: Any) -> None:
        self.ui_calls.append(getattr(fn, "__name__", "callable"))
        fn()

    def eval_js(self, code: str) -> None:
        self.evaluated_js.append(code)

    def send_notification(self, *_args: object, **_kwargs: object) -> None:
        pass

    def minimize(self) -> None:
        self.minimized += 1

    def toggle_maximize(self) -> None:
        self.maximized_toggles += 1

    def start_move(self) -> None:
        self.moves += 1

    def close(self) -> None:
        self.closed += 1

    def set_clipboard_monitor(self, enabled: bool) -> None:
        self.clipboard_mon_states.append(bool(enabled))


class CleanSubprocessImportWithoutGiTests(unittest.TestCase):
    def test_modules_import_and_bridge_runs_with_gi_and_posix_masked_out(self) -> None:
        """Verify bridge, web_capture, updater, link_analyzer, and host_resolvers import cleanly
        when PyGObject (`gi`) is completely absent and `sys.platform == 'win32'`."""
        script = r"""
import json, shutil, sys, tempfile, types
for blocked in ("gi", "gi.repository", "pty", "termios", "fcntl", "resource"):
    sys.modules[blocked] = None

if getattr(shutil, "_winapi", None) is None:
    shutil._winapi = types.SimpleNamespace(NeedCurrentDirectoryForExePath=lambda _p: False)
sys.platform = "win32"

import aether_dl.bridge as b
import aether_dl.web_capture as wc
import aether_dl.updater as upd
import aether_dl.host_resolvers as hr
import aether_dl.link_analyzer as la
from aether_dl.database import Database
from aether_dl.downloader import DownloadManager
from aether_dl.models import AppSettings

assert b._HAS_GLIB is False, f"Expected _HAS_GLIB=False, got {b._HAS_GLIB}"
assert hasattr(b.GLib, "idle_add"), "Expected _GLibFallback.idle_add for unittest.mock.patch compatibility"
assert wc._HAS_WEBKIT_GTK is False, "Expected _HAS_WEBKIT_GTK=False"
assert wc._has_webkit_gtk() is False, "Expected _has_webkit_gtk()=False"

class WinStub:
    def __init__(self):
        self.dispatched = 0
        self.js = []
    def run_on_main_thread(self, fn):
        self.dispatched += 1
        fn()
    def eval_js(self, code):
        self.js.append(code)
    def send_notification(self, *a, **k):
        pass

with tempfile.TemporaryDirectory() as tmp:
    db = Database(f"{tmp}/test.db")
    cfg = AppSettings(download_dir=tmp, notifications=False)
    dm = DownloadManager(db, cfg)
    win = WinStub()
    br = b.Bridge(win, db, dm, cfg)
    try:
        init_data = br._build_init_payload()
        assert init_data["app"]["platform"] == "windows", init_data["app"]
        br.emit_event("ping", {"ok": True})
        assert win.dispatched >= 1
        assert any("ping" in code for code in win.js)
    finally:
        br.shutdown()
        dm.shutdown()
        db.close()

print(json.dumps({"ok": True}))
"""
        proc = subprocess.run(
            [sys.executable, "-c", script],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"Subprocess failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
        self.assertTrue(json.loads(proc.stdout.strip().splitlines()[-1])["ok"])


class BridgeCrossPlatformTests(unittest.TestCase):
    def test_run_on_ui_dispatch_and_init_platform_flag(self) -> None:
        with managed_download_manager() as (_tmp, db, cfg, mgr):
            win = _WinStubWindow()
            with (
                patch.object(bridge_mod, "GLib", None),
                patch.object(sys, "platform", "win32"),
                patch.object(bridge_mod, "detect_torrent_engines", return_value={"active_engine": "", "engines": []}),
                patch.object(bridge_mod, "get_engine_status", return_value=[]),
                patch.object(bridge_mod, "detect_capture_browsers", return_value={"active_browser": "edge", "browsers": []}),
                patch.object(bridge_mod, "get_installed_versions", return_value={}),
            ):
                bridge = Bridge(win, db, mgr, cfg)  # type: ignore[arg-type]
                try:
                    init_payload = bridge._build_init_payload()
                    self.assertEqual(init_payload["app"]["platform"], "windows")

                    bridge.handle_message(json.dumps({"reqId": "r1", "action": "window_minimize", "payload": {}}))
                    bridge.handle_message(json.dumps({"reqId": "r2", "action": "window_toggle_maximize", "payload": {}}))
                    bridge.handle_message(json.dumps({"reqId": "r3", "action": "window_begin_drag", "payload": {}}))
                    bridge.handle_message(json.dumps({"reqId": "r4", "action": "quit_app", "payload": {}}))
                    self.assertEqual(win.minimized, 1)
                    self.assertEqual(win.maximized_toggles, 1)
                    self.assertEqual(win.moves, 1)
                    self.assertEqual(win.closed, 1)
                    self.assertGreaterEqual(len(win.ui_calls), 4)

                    # Direct fallback when window lacks run_on_main_thread and GLib is None
                    bare_calls: list[int] = []

                    class _BareWin:
                        def eval_js(self, _code: str) -> None:
                            bare_calls.append(1)

                        def send_notification(self, *_a: object) -> None:
                            pass

                    bridge2 = Bridge(_BareWin(), db, mgr, cfg)  # type: ignore[arg-type]
                    try:
                        bridge2.emit_event("hello", {"x": 1})
                        self.assertEqual(bare_calls, [1])
                    finally:
                        bridge2.shutdown()
                finally:
                    bridge.shutdown()

            with (
                patch.object(sys, "platform", "linux"),
                patch.object(bridge_mod, "detect_torrent_engines", return_value={"active_engine": "", "engines": []}),
                patch.object(bridge_mod, "get_engine_status", return_value=[]),
                patch.object(bridge_mod, "detect_capture_browsers", return_value={"active_browser": "webkit", "browsers": []}),
                patch.object(bridge_mod, "get_installed_versions", return_value={}),
            ):
                bridge_lin = Bridge(_WinStubWindow(), db, mgr, cfg)  # type: ignore[arg-type]
                try:
                    self.assertEqual(bridge_lin._build_init_payload()["app"]["platform"], "linux")
                finally:
                    bridge_lin.shutdown()

    def test_open_external_url_windows_startfile_and_webbrowser_fallback(self) -> None:
        with managed_download_manager() as (_tmp, db, cfg, mgr):
            bridge = Bridge(_WinStubWindow(), db, mgr, cfg)  # type: ignore[arg-type]
            try:
                started: list[str] = []
                with (
                    patch.object(sys, "platform", "win32"),
                    patch.object(bridge_mod.os, "startfile", side_effect=lambda u: started.append(u), create=True),
                ):
                    res = bridge._execute_action("open_external_url", {"url": "https://github.com/N3K0CH1/AetherDL/releases"})
                    self.assertEqual(res, {"ok": True})
                    self.assertEqual(started, ["https://github.com/N3K0CH1/AetherDL/releases"])

                # Fallback to webbrowser.open if os.startfile raises OSError
                with (
                    patch.object(sys, "platform", "win32"),
                    patch.object(bridge_mod.os, "startfile", side_effect=OSError("no assoc"), create=True),
                    patch.object(bridge_mod.webbrowser, "open", return_value=True) as wb_open,
                ):
                    res2 = bridge._execute_action("open_external_url", {"url": "https://example.com/docs"})
                    self.assertEqual(res2, {"ok": True})
                    wb_open.assert_called_once_with("https://example.com/docs")

                # Reject non-http(s) URLs on Windows too
                with patch.object(sys, "platform", "win32"):
                    for bad_url in ("file:///C:/Windows/System32/calc.exe", "javascript:alert(1)", "cmd://calc"):
                        with self.assertRaises(ValueError):
                            bridge._execute_action("open_external_url", {"url": bad_url})
            finally:
                bridge.shutdown()

    def test_open_folder_reveals_existing_file_and_falls_back_cleanly(self) -> None:
        with managed_download_manager() as (tmp, db, cfg, mgr):
            bridge = Bridge(_WinStubWindow(), db, mgr, cfg)  # type: ignore[arg-type]
            try:
                target_file = Path(tmp) / "AetherArchive.zip"
                target_file.write_bytes(b"PK\x03\x04test")

                # 1. Existing file path -> calls reveal_in_file_manager(target_file)
                with (
                    patch("aether_dl.platform_utils.reveal_in_file_manager", return_value=True, create=True) as mock_rev,
                    patch.object(bridge_mod, "open_path") as mock_open,
                ):
                    res = bridge._execute_action("open_folder", {"path": str(target_file)})
                    self.assertEqual(res, {"ok": True})
                    mock_rev.assert_called_once_with(target_file)
                    mock_open.assert_not_called()

                # 2. Fallback to open_path(folder) when reveal_in_file_manager returns False
                with (
                    patch.object(bridge_mod, "reveal_in_file_manager", return_value=False),
                    patch.object(bridge_mod, "open_path", return_value=True) as mock_open2,
                ):
                    res2 = bridge._execute_action("open_folder", {"path": str(target_file)})
                    self.assertEqual(res2, {"ok": True})
                    mock_open2.assert_called_once_with(target_file.parent)

                # 3. Lookup by download_id highlights completed file on disk
                dl_item = DownloadItem(
                    id="dl-show-1",
                    url="https://example.com/AetherArchive.zip",
                    filename="AetherArchive.zip",
                    save_dir=str(tmp),
                    status="completed",
                )
                with mgr._lock:
                    mgr._items[dl_item.id] = dl_item
                with patch.object(bridge_mod, "reveal_in_file_manager", return_value=True) as mock_rev_id:
                    res3 = bridge._execute_action("open_folder", {"id": "dl-show-1"})
                    self.assertEqual(res3, {"ok": True})
                    mock_rev_id.assert_called_once_with(target_file)

                # 4. Missing target file -> opens parent folder cleanly
                missing_file = Path(tmp) / "deleted_video.mp4"
                with patch.object(bridge_mod, "open_path", return_value=True) as mock_open3:
                    res4 = bridge._execute_action("open_folder", {"path": str(missing_file)})
                    self.assertEqual(res4, {"ok": True})
                    mock_open3.assert_called_once_with(Path(tmp))
            finally:
                bridge.shutdown()

    def test_get_legal_doc_pyinstaller_meipass_fallback_and_torrent_b64_import(self) -> None:
        with managed_download_manager() as (_tmp, db, cfg, mgr), tempfile.TemporaryDirectory() as fake_meipass:
            meipass_dir = Path(fake_meipass)
            (meipass_dir / "LICENSE").write_text("MOCK_MEIPASS_GPL_V3_TEXT", encoding="utf-8")
            (meipass_dir / "NOTICE").write_text("MOCK_MEIPASS_NOTICE_SECTION_7", encoding="utf-8")
            fake_pkg_file = meipass_dir / "pkg_sub" / "nested" / "bridge.py"
            fake_pkg_file.parent.mkdir(parents=True, exist_ok=True)

            bridge = Bridge(_WinStubWindow(), db, mgr, cfg)  # type: ignore[arg-type]
            try:
                with (
                    patch.object(bridge_mod, "__file__", str(fake_pkg_file)),
                    patch.object(sys, "_MEIPASS", str(meipass_dir), create=True),
                ):
                    lic = bridge._execute_action("get_legal_doc", {"name": "LICENSE"})
                    self.assertEqual(lic["content"], "MOCK_MEIPASS_GPL_V3_TEXT")
                    ntc = bridge._execute_action("get_legal_doc", {"name": "NOTICE"})
                    self.assertEqual(ntc["content"], "MOCK_MEIPASS_NOTICE_SECTION_7")

                # Also verify WinWindow's torrent-b64:// file picker payload works seamlessly
                fake_b64 = base64.b64encode(b"d8:announce15:http://t/announcede").decode("ascii")
                with patch.object(bridge, "grab_torrent_bytes", return_value=1) as mock_grab_tor:
                    bridge._handle_imported_file("req-t", f"torrent-b64://{fake_b64}", "ubuntu.torrent")
                    mock_grab_tor.assert_called_once()
            finally:
                bridge.shutdown()


class WebCaptureWindowsTests(unittest.TestCase):
    def test_windows_edge_chrome_brave_vivaldi_opera_discovery_without_webkit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pf = Path(tmp) / "Program Files"
            pf86 = Path(tmp) / "Program Files (x86)"
            local_app = Path(tmp) / "AppData" / "Local"

            # Scenario A: Clean Windows 10/11 machine with ONLY pre-installed Microsoft Edge
            edge_exe = pf86 / "Microsoft" / "Edge" / "Application" / "msedge.exe"
            edge_exe.parent.mkdir(parents=True, exist_ok=True)
            edge_exe.write_bytes(b"MZ_FAKE_MSEDGE")

            env_only_edge = {
                "ProgramFiles": str(pf),
                "ProgramFiles(x86)": str(pf86),
                "LOCALAPPDATA": str(local_app),
            }
            with (
                patch.object(sys, "platform", "win32"),
                patch.object(wc_mod, "_HAS_WEBKIT_GTK", False),
                patch.dict(os.environ, env_only_edge, clear=False),
                patch.object(wc_mod.shutil, "which", return_value=None),
            ):
                res_edge = wc_mod.detect_capture_browsers("auto")
                self.assertEqual(res_edge["best_browser"], "edge")
                self.assertEqual(res_edge["active_browser"], "edge")
                ids = [b["id"] for b in res_edge["browsers"]]
                self.assertNotIn("webkit", ids)
                by_id = {b["id"]: b for b in res_edge["browsers"]}
                self.assertTrue(by_id["edge"]["available"])
                self.assertEqual(by_id["edge"]["command"], [str(edge_exe)])

                # Even if user config had preferred='webkit' from Linux, Windows falls back to Edge
                res_from_wk = wc_mod.detect_capture_browsers("webkit")
                self.assertEqual(res_from_wk["active_browser"], "edge")

            # Scenario B: Multi-browser Windows desktop (Chrome, Chromium, Brave, Vivaldi, Opera, Edge)
            chrome_exe = pf / "Google" / "Chrome" / "Application" / "chrome.exe"
            chromium_exe = local_app / "Chromium" / "Application" / "chrome.exe"
            brave_exe = pf / "BraveSoftware" / "Brave-Browser" / "Application" / "brave.exe"
            vivaldi_exe = local_app / "Vivaldi" / "Application" / "vivaldi.exe"
            opera_exe = pf / "Opera" / "launcher.exe"
            for p in (chrome_exe, chromium_exe, brave_exe, vivaldi_exe, opera_exe):
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b"MZ_FAKE")

            with (
                patch.object(sys, "platform", "win32"),
                patch.object(wc_mod, "_HAS_WEBKIT_GTK", False),
                patch.dict(os.environ, env_only_edge, clear=False),
                patch.object(wc_mod.shutil, "which", return_value=None),
            ):
                res_all = wc_mod.detect_capture_browsers("auto")
                by_id_all = {b["id"]: b for b in res_all["browsers"]}
                self.assertEqual(res_all["best_browser"], "chrome")
                self.assertEqual(by_id_all["chrome"]["command"], [str(chrome_exe)])
                self.assertEqual(by_id_all["chromium"]["command"], [str(chromium_exe)])
                self.assertEqual(by_id_all["brave"]["command"], [str(brave_exe)])
                self.assertEqual(by_id_all["vivaldi"]["command"], [str(vivaldi_exe)])
                self.assertEqual(by_id_all["edge"]["command"], [str(edge_exe)])
                self.assertEqual(by_id_all["opera"]["command"], [str(opera_exe)])

                self.assertEqual(wc_mod.detect_capture_browsers("opera")["active_browser"], "opera")
                self.assertEqual(wc_mod.detect_capture_browsers("edge")["active_browser"], "edge")

    def test_windows_cdp_profile_dir_skips_chmod_and_taskkill_terminates_tree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with (
                patch.object(sys, "platform", "win32"),
                patch.object(wc_mod, "data_home", return_value=Path(tmp)),
                patch.object(Path, "chmod", side_effect=AssertionError("chmod must not run on Windows")),
            ):
                cdp_root = wc_mod._chromium_capture_root()
                self.assertEqual(cdp_root, Path(tmp) / "aether-dl" / "cdp-profile")
                self.assertTrue((cdp_root / "profile").is_dir())
                self.assertTrue((cdp_root / "staging").is_dir())

            # Verify _terminate_process_tree runs taskkill /F /T /PID with CREATE_NO_WINDOW on Windows (os.name == 'nt')
            fake_proc = MagicMock()
            fake_proc.pid = 42424
            fake_proc.poll.return_value = None
            with (
                patch.object(sys, "platform", "win32"),
                patch.object(wc_mod.os, "name", "nt"),
                patch.object(wc_mod.subprocess, "run") as mock_run,
            ):
                wc_mod._terminate_process_tree(fake_proc)
                mock_run.assert_called_once()
                cmd_arg = mock_run.call_args.args[0]
                self.assertEqual(cmd_arg, ["taskkill", "/F", "/T", "/PID", "42424"])
                self.assertEqual(mock_run.call_args.kwargs.get("creationflags"), EXPECTED_CREATE_NO_WINDOW)
                self.assertEqual(mock_run.call_args.kwargs.get("stdin"), subprocess.DEVNULL)
                fake_proc.wait.assert_called_once()

    def test_capture_session_manager_uses_chromium_exclusively_without_webkit(self) -> None:
        bridge = MagicMock()
        bridge.settings.download_dir = tempfile.gettempdir()
        bridge.settings.capture_browser = "auto"
        bridge.settings.capture_auto_advance = True

        edge_spec = {
            "id": "edge",
            "name": "Microsoft Edge",
            "short_name": "Edge",
            "kind": "native",
            "available": True,
            "command": [r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"],
            "flatpak_id": "",
        }
        with (
            patch.object(sys, "platform", "win32"),
            patch.object(wc_mod, "_HAS_WEBKIT_GTK", False),
            patch.object(wc_mod, "GLib", None),
        ):
            csm = wc_mod.CaptureSessionManager(None, bridge)
            launched: list[tuple[str, dict[str, Any]]] = []
            done_ev = threading.Event()

            def _fake_open(url: str, spec: dict[str, Any], **_kw: Any) -> None:
                launched.append((url, spec))
                done_ev.set()

            with (
                patch.object(
                    wc_mod,
                    "detect_capture_browsers",
                    return_value={"browsers": [edge_spec], "best_browser": "edge", "active_browser": "edge"},
                ),
                patch.object(csm._chromium, "open_url", side_effect=_fake_open),
            ):
                # Even with hidden_first=True on a plain URL, Windows must use Chromium/Edge directly
                csm.open_url("https://example.com/js-gate", hidden_first=True)
                self.assertTrue(done_ev.wait(3.0))
                self.assertEqual(len(launched), 1)
                self.assertEqual(launched[0][1]["id"], "edge")

            # Verify threading.Timer fallback when GLib is None
            tick_ev = threading.Event()
            handle = csm._schedule_timer_ms(20, lambda: (tick_ev.set(), False)[1])
            self.assertTrue(tick_ev.wait(2.0))
            csm._cancel_timer_handle(handle)
            csm.shutdown()

    def test_chromium_capture_manager_windows_popen_uses_creationflags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bridge = MagicMock()
            bridge.settings.download_dir = tmp
            bridge.settings.capture_auto_advance = False
            cm = wc_mod.ChromiumCaptureManager(bridge)

            edge_spec = {
                "id": "edge",
                "name": "Microsoft Edge",
                "short_name": "Edge",
                "kind": "native",
                "available": True,
                "command": [r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"],
                "flatpak_id": "",
            }
            fake_proc = MagicMock()
            fake_proc.pid = 77777
            fake_proc.poll.return_value = None

            fake_ver_resp = MagicMock(status_code=200)
            fake_ver_resp.json.return_value = {
                "webSocketDebuggerUrl": "ws://127.0.0.1:9222/devtools/browser/abc",
                "User-Agent": "Mozilla/5.0 Edg/131.0",
            }
            fake_http_cli = MagicMock()
            fake_http_cli.__enter__.return_value = fake_http_cli
            fake_http_cli.get.return_value = fake_ver_resp

            fake_ws = MagicMock(_closed=False)
            fake_ws.call.side_effect = lambda method, *_a, **_k: (
                {"targetInfos": [{"type": "page", "targetId": "t1"}]}
                if method == "Target.getTargets"
                else {"sessionId": "s1"}
                if method == "Target.attachToTarget"
                else {}
            )

            with (
                patch.object(sys, "platform", "win32"),
                patch.object(wc_mod, "data_home", return_value=Path(tmp)),
                patch.object(wc_mod.subprocess, "Popen", return_value=fake_proc) as mock_popen,
                patch.object(wc_mod.httpx, "Client", return_value=fake_http_cli),
                patch.object(wc_mod, "_CdpWebSocket", return_value=fake_ws),
                patch.object(wc_mod.subprocess, "run"),
            ):
                try:
                    cm.open_url("https://1fichier.com/?win_cdp", edge_spec, save_dir=tmp)
                    mock_popen.assert_called_once()
                    popen_kw = mock_popen.call_args.kwargs
                    self.assertNotIn("start_new_session", popen_kw)
                    self.assertEqual(popen_kw.get("stdin"), subprocess.DEVNULL)
                    self.assertEqual(
                        popen_kw.get("creationflags"),
                        EXPECTED_CREATE_NO_WINDOW | EXPECTED_CREATE_NEW_PROCESS_GROUP,
                    )
                    cmd_list = mock_popen.call_args.args[0]
                    self.assertEqual(cmd_list[0], r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")
                    self.assertTrue(any("cdp-profile" in arg for arg in cmd_list))
                finally:
                    cm.shutdown()


class UpdaterAndAnalyzerWindowsTests(unittest.TestCase):
    def test_updater_frozen_pyinstaller_environment_and_no_self_spawn(self) -> None:
        import importlib.metadata

        orig_ver = importlib.metadata.version

        def _fake_meta_ver(pkg: str) -> str:
            if pkg == "deno":
                raise importlib.metadata.PackageNotFoundError("deno")
            return orig_ver(pkg)

        with patch.object(sys, "frozen", True, create=True):
            env = upd_mod.get_updater_environment()
            self.assertTrue(env["frozen"])
            self.assertFalse(env["can_update_in_app"])
            self.assertIn("GitHub Releases", env["hint"])

            upd_res = upd_mod.update_packages(["yt-dlp"])
            self.assertFalse(upd_res["ok"])
            self.assertIn("GitHub Releases", upd_res["error"])

            # Frozen AetherDL.exe must NEVER run [sys.executable, "-c", ...]
            with (
                patch.object(upd_mod.importlib.metadata, "version", side_effect=_fake_meta_ver),
                patch.object(upd_mod, "_detect_system_deno_version", return_value="2.1.4"),
                patch.object(upd_mod.subprocess, "run", side_effect=AssertionError("Frozen build spawned subprocess!")),
            ):
                vers = upd_mod.get_installed_versions()
                self.assertEqual(vers.get("deno"), "2.1.4")
                self.assertIn("httpx", vers)

    def test_updater_windows_deno_exe_and_create_no_window_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            venv_dir = Path(tmp) / "Scripts"
            venv_dir.mkdir(parents=True, exist_ok=True)
            fake_python = venv_dir / "python.exe"
            fake_deno = venv_dir / "deno.exe"
            fake_python.write_bytes(b"MZ")
            fake_deno.write_bytes(b"MZ")

            fake_proc = MagicMock(returncode=0, stdout="deno 2.2.1 (release, x86_64-pc-windows-msvc)\n", stderr="")
            with (
                patch.object(sys, "platform", "win32"),
                patch.object(sys, "executable", str(fake_python)),
                patch.object(upd_mod.subprocess, "run", return_value=fake_proc) as mock_run,
            ):
                ver = upd_mod._detect_system_deno_version()
                self.assertEqual(ver, "2.2.1")
                self.assertEqual(mock_run.call_args.args[0], [str(fake_deno), "--version"])
                self.assertEqual(mock_run.call_args.kwargs.get("creationflags"), EXPECTED_CREATE_NO_WINDOW)
                self.assertEqual(mock_run.call_args.kwargs.get("stdin"), subprocess.DEVNULL)

            # Also check %USERPROFILE%\.deno\bin\deno.exe discovery
            user_prof = Path(tmp) / "UserHome"
            home_deno = user_prof / ".deno" / "bin" / "deno.exe"
            home_deno.parent.mkdir(parents=True, exist_ok=True)
            home_deno.write_bytes(b"MZ")
            empty_py = Path(tmp) / "EmptyPy" / "python.exe"
            empty_py.parent.mkdir(parents=True, exist_ok=True)
            with (
                patch.object(sys, "platform", "win32"),
                patch.object(sys, "executable", str(empty_py)),
                patch.dict(os.environ, {"USERPROFILE": str(user_prof)}, clear=False),
                patch.object(upd_mod.subprocess, "run", return_value=fake_proc) as mock_run2,
            ):
                self.assertEqual(upd_mod._detect_system_deno_version(), "2.2.1")
                self.assertEqual(mock_run2.call_args.args[0], [str(home_deno), "--version"])

            # Verify pip install passes CREATE_NO_WINDOW on Windows
            pip_ok = MagicMock(returncode=0, stdout="Successfully installed yt-dlp-2026.12.1", stderr="")
            with (
                patch.object(sys, "platform", "win32"),
                patch.object(upd_mod, "get_updater_environment", return_value={"can_update_in_app": True, "hint": "", "frozen": False}),
                patch.object(upd_mod, "get_installed_versions", return_value={"yt-dlp": "2026.11.1"}),
                patch.object(upd_mod, "check_package_updates", return_value={"packages": [{"name": "yt-dlp", "current_version": "2026.12.1"}], "updates_available": 0, "environment": {}}),
                patch.object(upd_mod.subprocess, "run", return_value=pip_ok) as mock_pip,
            ):
                res_upd = upd_mod.update_packages(["yt-dlp"])
                self.assertTrue(res_upd["ok"])
                self.assertEqual(mock_pip.call_args.kwargs.get("creationflags"), EXPECTED_CREATE_NO_WINDOW)
                self.assertEqual(mock_pip.call_args.kwargs.get("stdin"), subprocess.DEVNULL)

    def test_link_analyzer_and_resolvers_windows_path_and_ffmpeg_safety(self) -> None:
        with (
            patch.object(sys, "platform", "win32"),
            patch.object(la_mod, "detect_js_runtimes", return_value={"deno": {"path": r"C:\Tools\deno.exe"}}),
            patch.object(la_mod, "detect_torrent_engines", return_value={"active_engine": None, "engines": [], "system_libs": {}}),
            patch.object(la_mod, "find_binary", side_effect=lambda b: r"C:\Tools\ffmpeg.exe" if b == "ffmpeg" else None),
            patch.object(la_mod, "find_7z", return_value=r"C:\Program Files\7-Zip\7z.exe"),
            patch.object(la_mod, "find_unrar", return_value=None),
            patch.object(la_mod.subprocess, "check_output", return_value="ffmpeg version 7.1-essentials_build\n") as mock_ff,
        ):
            engines = la_mod.get_engine_status()
            self.assertEqual(mock_ff.call_args.kwargs.get("creationflags"), EXPECTED_CREATE_NO_WINDOW)
            self.assertEqual(mock_ff.call_args.kwargs.get("stdin"), subprocess.DEVNULL)
            by_name = {e["name"]: e for e in engines}
            self.assertEqual(by_name["FFmpeg Muxer & Transcoder"]["version"], "7.1-essentials_build")
            self.assertTrue(by_name["7-Zip Archive Extractor"]["available"])

        # URL with colon/query ending in .torrent must never be treated as a local file
        self.assertFalse(la_mod._is_local_torrent_file("https://tracker.example/dl?file=linux:x64.torrent"))
        self.assertEqual(la_mod.replace_media_ext("Python 3.12 Guide.webm", ".mp4"), "Python 3.12 Guide.mp4")

        # Archive.org nested POSIX path resolves clean basename across OSes
        fake_archive_json = {
            "metadata": {"title": "Retro Pack"},
            "files": [{"name": "subdir/nested/game_v1.zip", "format": "ZIP", "size": "2048"}],
        }
        fake_resp = MagicMock(status_code=200)
        fake_resp.json.return_value = fake_archive_json
        fake_cli = MagicMock()
        fake_cli.__enter__.return_value = fake_cli
        fake_cli.get.return_value = fake_resp
        with patch.object(hr_mod, "_make_resolver_client", return_value=fake_cli):
            items = hr_mod._resolve_archive_org("https://archive.org/details/retro-pack")
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0].filename, "game_v1.zip")


class DualOsWorkflowsTests(unittest.TestCase):
    def test_ci_and_build_windows_workflows_structure(self) -> None:
        ci_text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        for required in (
            "test-linux:",
            "runs-on: ubuntu-latest",
            "test-windows:",
            "runs-on: windows-latest",
            "actions/setup-python@v5",
            'python-version: "3.12"',
            "requirements-windows.txt",
            "compileall -q aether_dl tests",
            "node --check aether_dl/ui/i18n.js",
            "node --check aether_dl/ui/app.js",
        ):
            self.assertIn(required, ci_text)

        bw_path = ROOT / ".github" / "workflows" / "build-windows.yml"
        self.assertTrue(bw_path.is_file())
        bw_text = bw_path.read_text(encoding="utf-8")
        for required in (
            "workflow_dispatch:",
            "- \"v*\"",
            "permissions:\n  contents: write",
            "runs-on: windows-latest",
            "actions/setup-python@v5",
            "scripts/build-windows.ps1",
            "[regex]::Escape($Ver)",
            "-windows-x64-setup.exe",
            "-windows-x64-portable.zip",
            "SHA256SUMS-windows.txt",
            "actions/upload-artifact@v4",
            "^(?i)(false|0|no|skip|none)$",
            "Skipping GitHub Release upload (workflow_dispatch without release target).",
            "for ($Attempt = 1; $Attempt -le 3; $Attempt++)",
            "gh release upload $Tag @Assets --clobber",
        ):
            self.assertIn(required, bw_text)

    def test_owned_modules_pass_stdin_devnull_on_every_subprocess_spawn(self) -> None:
        """PyInstaller console=False requires stdin=subprocess.DEVNULL whenever stdout/stderr are redirected."""
        import ast

        checked_files = sorted(
            {
                ROOT / "aether_dl/bridge.py",
                ROOT / "aether_dl/web_capture.py",
                ROOT / "aether_dl/updater.py",
                ROOT / "aether_dl/link_analyzer.py",
                ROOT / "aether_dl/fs_io.py",
                ROOT / "aether_dl/archives.py",
                *(ROOT / "aether_dl/capture").glob("*.py"),
                *(ROOT / "aether_dl/torrents").glob("*.py"),
                *(ROOT / "aether_dl/engine").glob("*.py"),
                *(ROOT / "aether_dl/resolvers").glob("*.py"),
            }
        )
        for py_path in checked_files:
            rel = str(py_path.relative_to(ROOT))
            src = py_path.read_text(encoding="utf-8")
            tree = ast.parse(src, filename=rel)
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "subprocess"
                    and node.func.attr in ("Popen", "run", "check_output")
                ):
                    kw_names = {k.arg for k in node.keywords if k.arg is not None}
                    has_unpacked_dict = any(k.arg is None for k in node.keywords)
                    if not has_unpacked_dict or "stdin" in kw_names:
                        self.assertIn("stdin", kw_names, f"{rel}:{node.lineno} missing stdin=subprocess.DEVNULL")
        self.assertIn('"stdin": subprocess.DEVNULL', (ROOT / "aether_dl/updater.py").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
