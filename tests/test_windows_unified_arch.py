# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Comprehensive tests for AetherDL v1.7.0 Windows 10/11 + Linux unified architecture."""

from __future__ import annotations

import ast
import base64
import ctypes
import json
import os
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from aether_dl import APP_ID, APP_NAME, APP_VERSION
from aether_dl import cookies as ck_mod
from aether_dl import main as main_mod
from aether_dl import platform_utils as pu_mod
from aether_dl import win_window as ww_mod
from aether_dl.database import Database


class _FakeEventHook:
    def __init__(self) -> None:
        self.handlers: list[Any] = []

    def __iadd__(self, fn: Any) -> "_FakeEventHook":
        self.handlers.append(fn)
        return self

    def fire(self, *args: object) -> None:
        for fn in list(self.handlers):
            fn(*args)


class _FakePyWebViewWindow:
    def __init__(self) -> None:
        self.evaluated: list[str] = []
        self.minimized = 0
        self.maximized = 0
        self.restored = 0
        self.destroyed = 0
        self.dialog_result: Any = None
        self.dialog_calls: list[tuple[Any, dict[str, Any]]] = []
        self.native = SimpleNamespace(Handle=SimpleNamespace(ToInt64=lambda: 0x123456789ABC))
        self.events = SimpleNamespace(
            before_load=_FakeEventHook(),
            loaded=_FakeEventHook(),
            maximized=_FakeEventHook(),
            restored=_FakeEventHook(),
            closed=_FakeEventHook(),
        )

    def evaluate_js(self, code: str) -> None:
        self.evaluated.append(code)

    def minimize(self) -> None:
        self.minimized += 1

    def maximize(self) -> None:
        self.maximized += 1

    def restore(self) -> None:
        self.restored += 1

    def destroy(self) -> None:
        self.destroyed += 1

    def create_file_dialog(self, dialog_type: Any, **kwargs: Any) -> Any:
        self.dialog_calls.append((dialog_type, kwargs))
        return self.dialog_result


class TestWindowsPlatformUtilsAndCookies(unittest.TestCase):
    """Tests cross-platform paths, Known Folders, binary discovery, file reveal & Windows cookie profiles."""

    def test_windows_data_home_and_known_folder_downloads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            local_app = Path(tmp) / "LocalAppData"
            local_app.mkdir(parents=True)
            win_dl = Path(tmp) / "D_Drive_Downloads"
            win_dl.mkdir(parents=True)

            freed_ptrs: list[Any] = []

            def _fake_shget(rfid: Any, flags: int, token: Any, ppsz: Any) -> int:
                _ = (rfid, flags, token)
                ppsz._obj.value = str(win_dl)
                return 0

            fake_windll = SimpleNamespace(
                shell32=SimpleNamespace(SHGetKnownFolderPath=_fake_shget),
                ole32=SimpleNamespace(CoTaskMemFree=lambda ptr: freed_ptrs.append(ptr)),
            )

            with (
                patch.object(sys, "platform", "win32"),
                patch.dict(os.environ, {"LOCALAPPDATA": str(local_app)}, clear=False),
                patch.object(ctypes, "windll", fake_windll, create=True),
            ):
                self.assertEqual(pu_mod.data_home(), local_app)
                self.assertEqual(pu_mod.data_home() / "aether-dl", local_app / "aether-dl")
                self.assertEqual(pu_mod.xdg_download_dir(), win_dl)
                self.assertEqual(len(freed_ptrs), 1)

            # Fallback when SHGetKnownFolderPath fails (e.g. non-zero HRESULT)
            fail_windll = SimpleNamespace(
                shell32=SimpleNamespace(SHGetKnownFolderPath=lambda *a: -2147467259),
                ole32=SimpleNamespace(CoTaskMemFree=lambda ptr: None),
            )
            user_prof = Path(tmp) / "UserProfile"
            with (
                patch.object(sys, "platform", "win32"),
                patch.dict(os.environ, {"LOCALAPPDATA": "", "USERPROFILE": str(user_prof)}, clear=False),
                patch.object(ctypes, "windll", fail_windll, create=True),
            ):
                self.assertEqual(pu_mod.xdg_download_dir(), user_prof / "Downloads")

    def test_windows_find_binary_and_js_runtimes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            meipass = root / "_MEI_bundle"
            (meipass / "bin").mkdir(parents=True)
            bundled_ffmpeg = meipass / "bin" / "ffmpeg.exe"
            bundled_ffmpeg.write_bytes(b"MZ_FFMPEG")

            pf = root / "ProgramFiles"
            (pf / "7-Zip").mkdir(parents=True)
            seven_z = pf / "7-Zip" / "7z.exe"
            seven_z.write_bytes(b"MZ_7Z")

            (pf / "qBittorrent").mkdir(parents=True)
            qb_exe = pf / "qBittorrent" / "qbittorrent.exe"
            qb_exe.write_bytes(b"MZ_QB")

            local_app = root / "LocalAppData"
            winget_links = local_app / "Microsoft" / "WinGet" / "Links"
            winget_links.mkdir(parents=True)
            aria_exe = winget_links / "aria2c.exe"
            aria_exe.write_bytes(b"MZ_ARIA2")

            user_prof = root / "User"
            deno_dir = user_prof / ".deno" / "bin"
            deno_dir.mkdir(parents=True)
            deno_exe = deno_dir / "deno.exe"
            deno_exe.write_bytes(b"MZ_DENO")

            volta_dir = local_app / "Volta" / "bin"
            volta_dir.mkdir(parents=True)
            node_exe = volta_dir / "node.exe"
            node_exe.write_bytes(b"MZ_NODE")

            with (
                patch.object(sys, "platform", "win32"),
                patch.object(sys, "_MEIPASS", str(meipass), create=True),
                patch("shutil.which", return_value=None),
                patch.dict(
                    os.environ,
                    {
                        "LOCALAPPDATA": str(local_app),
                        "APPDATA": str(user_prof / "AppData" / "Roaming"),
                        "USERPROFILE": str(user_prof),
                        "ProgramFiles": str(pf),
                        "ProgramFiles(x86)": str(root / "ProgramFiles_x86"),
                        "ProgramData": str(root / "ProgramData"),
                    },
                    clear=False,
                ),
            ):
                self.assertEqual(pu_mod.find_binary("ffmpeg"), str(bundled_ffmpeg))
                self.assertEqual(pu_mod.find_7z(), str(seven_z))
                self.assertEqual(pu_mod.find_binary("qbittorrent"), str(qb_exe))
                self.assertEqual(pu_mod.find_binary("aria2c"), str(aria_exe))
                self.assertIsNone(pu_mod.find_binary("..\\cmd.exe"))
                self.assertIsNone(pu_mod.find_binary("C:\\Windows\\System32\\cmd.exe"))

                runtimes = pu_mod.detect_js_runtimes(force_refresh=True)
                self.assertEqual(runtimes.get("deno", {}).get("path"), str(deno_exe))
                self.assertEqual(runtimes.get("node", {}).get("path"), str(node_exe))

            # Refresh Linux cache back after restoring sys.platform
            pu_mod.detect_js_runtimes(force_refresh=True)

    def test_windows_open_path_reveal_in_file_manager_and_process_tree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "Movies"
            folder.mkdir()
            target_file = folder / "video.mkv"
            target_file.write_bytes(b"video")

            started: list[str] = []
            with (
                patch.object(sys, "platform", "win32"),
                patch.object(os, "startfile", side_effect=lambda p: started.append(p), create=True),
                patch("subprocess.Popen") as popen_mock,
            ):
                self.assertTrue(pu_mod.open_path(folder))
                self.assertEqual(started, [str(folder.resolve())])

                # Directory passed to reveal_in_file_manager delegates to open_path
                self.assertTrue(pu_mod.reveal_in_file_manager(folder))
                self.assertEqual(len(started), 2)

                # File passed to reveal_in_file_manager invokes explorer.exe /select,<file> with CREATE_NO_WINDOW
                self.assertTrue(pu_mod.reveal_in_file_manager(target_file))
                popen_mock.assert_called_once()
                cmd_args = popen_mock.call_args[0][0]
                self.assertEqual(cmd_args, ["explorer.exe", f"/select,{target_file.resolve()}"])
                self.assertEqual(
                    popen_mock.call_args[1].get("creationflags"),
                    pu_mod.CREATE_NO_WINDOW,
                )

                hw = pu_mod.popen_hidden_kwargs()
                self.assertEqual(
                    hw,
                    {"creationflags": pu_mod.CREATE_NO_WINDOW | pu_mod.CREATE_NEW_PROCESS_GROUP},
                )

                fake_proc = MagicMock()
                fake_proc.pid = 4242
                fake_proc.poll.return_value = None
                with patch("subprocess.run") as run_mock:
                    pu_mod.terminate_process_tree(fake_proc, timeout=1.0)
                    run_mock.assert_called_once()
                    self.assertEqual(run_mock.call_args[0][0], ["taskkill", "/F", "/T", "/PID", "4242"])

            # Linux fallback via gdbus when gi is unavailable (explicitly force Linux branch even on Windows CI)
            with (
                patch.object(sys, "platform", "linux"),
                patch.object(pu_mod, "_on_windows", return_value=False),
                patch.dict(sys.modules, {"gi": None}),
                patch("aether_dl.platform_utils.find_binary", return_value="/usr/bin/gdbus"),
                patch("subprocess.run", return_value=SimpleNamespace(returncode=0)) as gdbus_run,
            ):
                self.assertTrue(pu_mod.reveal_in_file_manager(target_file))
                gdbus_cmd = gdbus_run.call_args[0][0]
                self.assertEqual(gdbus_cmd[0], "/usr/bin/gdbus")
                self.assertIn("org.freedesktop.FileManager1.ShowItems", gdbus_cmd)

    def test_cookies_windows_all_nine_browsers_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            roaming = Path(tmp) / "Roaming"
            local = Path(tmp) / "Local"
            db_files = [
                roaming / "Mozilla" / "Firefox" / "Profiles" / "abc.default-release" / "cookies.sqlite",
                roaming / "librewolf" / "Profiles" / "lw.default" / "cookies.sqlite",
                roaming / "Waterfox" / "Profiles" / "wf.default" / "cookies.sqlite",
                local / "Google" / "Chrome" / "User Data" / "Default" / "Network" / "Cookies",
                local / "Chromium" / "User Data" / "Default" / "Network" / "Cookies",
                local / "BraveSoftware" / "Brave-Browser" / "User Data" / "Default" / "Network" / "Cookies",
                local / "Microsoft" / "Edge" / "User Data" / "Default" / "Network" / "Cookies",
                local / "Vivaldi" / "User Data" / "Default" / "Network" / "Cookies",
                roaming / "Opera Software" / "Opera Stable" / "Network" / "Cookies",
            ]
            for f in db_files:
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_bytes(b"SQLite format 3\x00")

            with (
                patch.object(sys, "platform", "win32"),
                patch.dict(
                    os.environ,
                    {"APPDATA": str(roaming), "LOCALAPPDATA": str(local)},
                    clear=False,
                ),
            ):
                found = ck_mod.installed_browsers()
                found_ids = {b["id"] for b in found}
                self.assertEqual(
                    found_ids,
                    {"firefox", "librewolf", "waterfox", "chrome", "chromium", "brave", "edge", "vivaldi", "opera"},
                )
                cache_dir = ck_mod._cache_dir()
                self.assertEqual(cache_dir, local / "aether-dl" / "cache")


class TestWinAetherWindowAndSingleInstanceIPC(unittest.TestCase):
    """Tests WinAetherWindow RPC roundtrip, localhost UI/IPC server, pickers, clipboard, DWM & restart."""

    def test_rpc_roundtrip_window_controls_pickers_clipboard_and_dwm(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "test.db")
            fake_wv_win = _FakePyWebViewWindow()
            fake_webview = SimpleNamespace(
                FileDialog=SimpleNamespace(FOLDER="FOLDER_MODE", OPEN="OPEN_MODE"),
                create_window=MagicMock(return_value=fake_wv_win),
                start=MagicMock(),
            )

            dwm_calls: list[tuple[int, int]] = []
            post_msg_calls: list[tuple[int, int]] = []
            clip_state = {"seq": 10, "text": "initial non-url text"}

            def _fake_dwm_set(hwnd: Any, attr: int, val_ptr: Any, size: int) -> int:
                _ = (hwnd, size)
                val = ctypes.cast(val_ptr, ctypes.POINTER(ctypes.c_int)).contents.value
                dwm_calls.append((int(attr), int(val)))
                return 0

            def _fake_post_msg(hwnd: Any, msg: int, wparam: int, lparam: int) -> int:
                _ = (hwnd, lparam)
                post_msg_calls.append((int(msg), int(wparam)))
                return 1

            fake_windll = SimpleNamespace(
                shell32=SimpleNamespace(SetCurrentProcessExplicitAppUserModelID=MagicMock(return_value=0)),
                dwmapi=SimpleNamespace(DwmSetWindowAttribute=_fake_dwm_set),
                user32=SimpleNamespace(
                    ReleaseCapture=MagicMock(return_value=1),
                    PostMessageW=_fake_post_msg,
                    GetClipboardSequenceNumber=MagicMock(side_effect=lambda: clip_state["seq"]),
                    IsIconic=MagicMock(return_value=1),
                    ShowWindow=MagicMock(return_value=1),
                    SetForegroundWindow=MagicMock(return_value=1),
                ),
            )

            with (
                patch.object(ww_mod, "webview", fake_webview),
                patch.object(ctypes, "windll", fake_windll, create=True),
                patch.object(ww_mod, "win32_read_clipboard_unicode", side_effect=lambda: clip_state["text"]),
                patch.object(
                    ww_mod,
                    "win32_write_clipboard_unicode",
                    side_effect=lambda t: (
                        clip_state.__setitem__("text", t),
                        clip_state.__setitem__("seq", clip_state["seq"] + 1),
                        True,
                    )[2],
                ),
            ):
                self.assertTrue(ww_mod.set_windows_app_user_model_id(APP_ID))
                win = ww_mod.WinAetherWindow(db=db, start_background_services=False)
                try:
                    win.settings.download_dir = tmp
                    win.create_webview_window("http://127.0.0.1:9999/test")
                    fake_wv_win.events.loaded.fire()

                    # 1. Shim injected + Win11 DWM rounded corners & dark mode applied on load
                    self.assertTrue(any("__aetherWinShimInstalled" in s for s in fake_wv_win.evaluated))
                    self.assertIn((ww_mod.DWMWA_USE_IMMERSIVE_DARK_MODE, 1), dwm_calls)
                    self.assertIn((ww_mod.DWMWA_WINDOW_CORNER_PREFERENCE, ww_mod.DWMWCP_ROUND), dwm_calls)

                    # 2. Full JS -> Python Bridge -> JS RPC roundtrip (via WinAetherWindow.run_on_main_thread)
                    fake_wv_win.evaluated.clear()
                    win._js_api.post_message(
                        json.dumps({"reqId": "req_legal_1", "action": "get_legal_doc", "payload": {"name": "LICENSE"}})
                    )
                    for _ in range(80):
                        if any("req_legal_1" in s for s in fake_wv_win.evaluated):
                            break
                        time.sleep(0.02)
                    self.assertTrue(
                        any("req_legal_1" in s and "AetherBridge.onResponse" in s for s in fake_wv_win.evaluated),
                        f"Expected Bridge RPC reply in evaluated JS, got: {fake_wv_win.evaluated}",
                    )

                    # 3. Frameless drag, 8-edge resize, minimize & maximize state sync
                    win.start_move()
                    win.start_resize("se")
                    self.assertIn((ww_mod.WM_NCLBUTTONDOWN, ww_mod.HTCAPTION), post_msg_calls)
                    self.assertIn((ww_mod.WM_NCLBUTTONDOWN, ww_mod.HTBOTTOMRIGHT), post_msg_calls)
                    win.minimize()
                    self.assertEqual(fake_wv_win.minimized, 1)
                    with patch.object(win.bridge, "emit_event") as emit_mock:
                        win.toggle_maximize()
                        self.assertTrue(win._is_maximized)
                        self.assertEqual(fake_wv_win.maximized, 1)
                        emit_mock.assert_called_with(
                            "window_state_changed",
                            {"maximized": True, "fullscreen": False, "tiled": False},
                        )
                        win.toggle_maximize()
                        self.assertFalse(win._is_maximized)
                        self.assertEqual(fake_wv_win.restored, 1)

                    # 4. Folder picker & .torrent base64 file picker
                    chosen_dir = str(Path(tmp) / "PickedDir")
                    Path(chosen_dir).mkdir()
                    fake_wv_win.dialog_result = (chosen_dir,)
                    picked_folders: list[str | None] = []
                    done_ev = threading.Event()
                    win.pick_folder(tmp, lambda p: (picked_folders.append(p), done_ev.set()))
                    self.assertTrue(done_ev.wait(2.0))
                    self.assertEqual(picked_folders, [chosen_dir])

                    torrent_bytes = (
                        b"d8:announce18:http://t.local/ann4:infod6:lengthi1024e4:name8:test.iso12:piece lengthi16384e6:pieces20:"
                        + (b"x" * 20)
                        + b"ee"
                    )
                    torrent_file = Path(tmp) / "sample.torrent"
                    torrent_file.write_bytes(torrent_bytes)
                    fake_wv_win.dialog_result = (str(torrent_file),)
                    picked_files: list[tuple[str | None, str | None]] = []
                    file_ev = threading.Event()
                    win.pick_text_file(lambda content, name: (picked_files.append((content, name)), file_ev.set()))
                    self.assertTrue(file_ev.wait(2.0))
                    self.assertEqual(len(picked_files), 1)
                    content, fname = picked_files[0]
                    self.assertEqual(fname, "sample.torrent")
                    assert content is not None
                    self.assertTrue(content.startswith("__TORRENT_B64__:"))
                    decoded = base64.b64decode(content[len("__TORRENT_B64__:") :])
                    self.assertEqual(decoded, torrent_bytes)

                    # End-to-end Bridge import_link_file RPC with WinAetherWindow .torrent base64 picker
                    fake_wv_win.evaluated.clear()
                    win._js_api.post_message(
                        json.dumps({"reqId": "req_imp_torrent", "action": "import_link_file", "payload": {}})
                    )
                    for _ in range(80):
                        if any("req_imp_torrent" in s for s in fake_wv_win.evaluated):
                            break
                        time.sleep(0.02)
                    self.assertTrue(
                        any("req_imp_torrent" in s and '"count": 1' in s for s in fake_wv_win.evaluated),
                        f"Expected import_link_file count=1 reply, got: {fake_wv_win.evaluated}",
                    )

                    # 5. Clipboard monitor: ignores unchanged sequence & self-copied URLs, grabs external URLs
                    win.settings.clipboard_monitor = True
                    win.seed_clipboard_monitor()
                    with patch.object(win.bridge, "grab_links_from_text") as grab_mock:
                        # Unchanged sequence -> no grab
                        win._poll_clipboard_once()
                        grab_mock.assert_not_called()

                        # Self-copied URL -> sequence increments, but hash matches self-copied -> ignored!
                        win.copy_to_clipboard("https://example.com/self-copied.zip")
                        win._poll_clipboard_once()
                        grab_mock.assert_not_called()

                        # External copy -> sequence increments + new URL -> grabbed!
                        clip_state["text"] = "Check out https://cdn.example.org/release-1.7.0.tar.gz now"
                        clip_state["seq"] += 1
                        win._poll_clipboard_once()
                        grab_mock.assert_called_once_with(
                            "https://cdn.example.org/release-1.7.0.tar.gz",
                            source="clipboard",
                        )

                    # 6. Safe PowerShell Toast Notification passes untrusted strings via env vars only
                    win.settings.notifications = True
                    with patch("subprocess.run") as toast_run:
                        win.send_notification("Complete $(calc.exe)", "file'\"<>&.zip")
                        for _ in range(40):
                            if toast_run.called:
                                break
                            time.sleep(0.02)
                        self.assertTrue(toast_run.called)
                        ps_args = toast_run.call_args[0][0]
                        self.assertEqual(ps_args[0], "powershell.exe")
                        self.assertNotIn("calc.exe", " ".join(ps_args))
                        ps_env = toast_run.call_args[1]["env"]
                        self.assertEqual(ps_env["AETHER_NOTIF_TITLE"], "Complete $(calc.exe)")
                        self.assertEqual(ps_env["AETHER_NOTIF_BODY"], "file'\"<>&.zip")
                finally:
                    win._shutdown_resources()

    def test_localhost_ui_server_meipass_and_single_instance_ipc_handoff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            inst_file = Path(tmp) / "aether-dl" / "instance.json"
            received: list[list[str]] = []
            handoff_ev = threading.Event()

            def _on_handoff(args: list[str]) -> None:
                received.append(args)
                handoff_ev.set()

            def _http_get(url: str) -> tuple[int, bytes]:
                parsed = urllib.parse.urlsplit(url)
                conn = ww_mod.http.client.HTTPConnection(parsed.hostname or "127.0.0.1", parsed.port or srv.port, timeout=3.0)
                try:
                    conn.request("GET", parsed.path)
                    resp = conn.getresponse()
                    return resp.status, resp.read()
                finally:
                    conn.close()

            srv = ww_mod._LocalHostBridgeServer(on_handoff=_on_handoff, instance_path=inst_file)
            srv.start()
            try:
                self.assertTrue(inst_file.is_file())
                # 1. UI HTML includes injected WebKit shim; relative ../../assets/icons/128.png resolves cleanly
                st_html, raw_html = _http_get(srv.ui_url)
                self.assertEqual(st_html, 200)
                self.assertIn("window.webkit.messageHandlers.aether", raw_html.decode("utf-8"))

                icon_url = urllib.parse.urljoin(srv.ui_url, "../../assets/icons/128.png")
                st_ico, raw_ico = _http_get(icon_url)
                self.assertEqual(st_ico, 200)
                self.assertTrue(raw_ico[:8].startswith(b"\x89PNG"))

                # Wrong token -> 403 Forbidden
                bad_url = f"http://127.0.0.1:{srv.port}/wrong_token/aether_dl/ui/index.html"
                st_bad, _ = _http_get(bad_url)
                self.assertEqual(st_bad, 403)

                # Path traversal outside ui/ -> 403 or 404
                trav_url = f"http://127.0.0.1:{srv.port}/{srv.ui_token}/aether_dl/ui/../../main.py"
                st_trav, _ = _http_get(trav_url)
                self.assertIn(st_trav, (403, 404))

                # 2. Second instance CLI handoff succeeds and forwards magnet link
                magnet = "magnet:?xt=urn:btih:" + ("a" * 40) + "&dn=Ubuntu"
                handed_off = ww_mod.try_handoff_to_running_instance(
                    ["AetherDL.exe", magnet],
                    instance_path=inst_file,
                )
                self.assertTrue(handed_off)
                self.assertTrue(handoff_ev.wait(2.0))
                self.assertEqual(received, [[magnet]])
            finally:
                srv.stop()

            self.assertFalse(inst_file.exists())
            # Stale instance.json on closed port returns False cleanly
            inst_file.write_text(json.dumps({"pid": 999999, "port": srv.port, "token": "dead"}), encoding="utf-8")
            self.assertFalse(
                ww_mod.try_handoff_to_running_instance(["AetherDL.exe", magnet], instance_path=inst_file, timeout=0.3)
            )

            # 3. PyInstaller _MEIPASS resolution
            fake_mei = Path(tmp) / "_MEI999"
            (fake_mei / "aether_dl" / "ui").mkdir(parents=True)
            (fake_mei / "aether_dl" / "ui" / "index.html").write_text("<html></html>", encoding="utf-8")
            (fake_mei / "assets" / "icons").mkdir(parents=True)
            (fake_mei / "assets" / "icons" / "aether.ico").write_bytes(b"\x00\x00\x01\x00")
            with patch.object(sys, "_MEIPASS", str(fake_mei), create=True):
                self.assertEqual(ww_mod.resolve_ui_index_path(), fake_mei / "aether_dl" / "ui" / "index.html")
                self.assertEqual(ww_mod.resolve_app_icon_path(), fake_mei / "assets" / "icons" / "aether.ico")

    def test_windows_main_dispatch_version_and_detached_restart(self) -> None:
        # --version and --help/-h exit 0 without touching GUI (even on win32)
        with patch.object(sys, "platform", "win32"), patch("builtins.print") as pr_mock:
            self.assertEqual(main_mod.main(["AetherDL.exe", "--version"]), 0)
            pr_mock.assert_called_once_with(f"{APP_NAME} {APP_VERSION}")

        for flag in ("--help", "-h"):
            with patch.object(sys, "platform", "win32"), patch("builtins.print") as pr_help:
                self.assertEqual(main_mod.main(["AetherDL.exe", flag]), 0)
                pr_help.assert_called_once()
                self.assertIn("Usage: aether-dl", pr_help.call_args[0][0])

        # sys.platform == "win32" dispatches to run_windows_app
        with (
            patch.object(sys, "platform", "win32"),
            patch.object(ww_mod, "run_windows_app", return_value=0) as rwa_mock,
        ):
            self.assertEqual(main_mod.main(["AetherDL.exe", "https://example.com/a.zip"]), 0)
            rwa_mock.assert_called_once_with(["AetherDL.exe", "https://example.com/a.zip"])

        # Detached Windows relaunch never combines DETACHED_PROCESS with CREATE_NO_WINDOW (WinError 87 safe)
        DETACHED_PROCESS = 0x00000008
        with patch("subprocess.Popen") as popen_mock:
            ww_mod.spawn_windows_relaunch()
            popen_mock.assert_called_once()
            flags = int(popen_mock.call_args[1].get("creationflags", 0))
            self.assertTrue(bool(flags & pu_mod.CREATE_NO_WINDOW))
            self.assertTrue(bool(flags & pu_mod.CREATE_NEW_PROCESS_GROUP))
            self.assertFalse(bool((flags & pu_mod.CREATE_NO_WINDOW) and (flags & DETACHED_PROCESS)))

    def test_open_capture_window_cross_thread_release_capture_and_dblclick_shim(self) -> None:
        from aether_dl.proxy_manager import NoHealthyProxyError, RouteSpec

        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "cap_test.db")
            win = ww_mod.WinAetherWindow(db=db, start_background_services=False)
            try:
                win.settings.download_dir = tmp
                fake_route = RouteSpec.direct()
                fake_ep = ("http://127.0.0.1:45123", "user1", "pass1")

                # 1a. open_capture_window happy path forwards route_spec + chromium_proxy_endpoint (eff_ep)
                with (
                    patch.object(win.bridge, "_select_capture_route", return_value=(fake_route, fake_ep)),
                    patch.object(win.capture_manager, "open_url") as open_url_mock,
                ):
                    win.open_capture_window(
                        "https://filehost.example/dl/abc",
                        grabbed_id="g1",
                        replace_download_id="d1",
                        hidden_first=True,
                        unwrap_mode=False,
                        skip_preintercept=True,
                    )
                    open_url_mock.assert_called_once()
                    kw = open_url_mock.call_args[1]
                    self.assertIs(kw["route_spec"], fake_route)
                    self.assertEqual(kw["chromium_proxy_endpoint"], fake_ep)
                    self.assertEqual(kw["save_dir"], tmp)
                    self.assertTrue(kw["hidden_first"])
                    self.assertTrue(kw["skip_preintercept"])

                # 1b. open_capture_window NoHealthyProxyError emits redacted warning toast and never opens capture
                with (
                    patch.object(
                        win.bridge,
                        "_select_capture_route",
                        side_effect=NoHealthyProxyError("Proxy socks5://alice:topSecret99@10.1.2.3:1080 unreachable"),
                    ),
                    patch.object(win.capture_manager, "open_url") as open_url_err_mock,
                    patch.object(win.bridge, "emit_event") as emit_err_mock,
                ):
                    win.open_capture_window("https://filehost.example/dl/abc")
                    open_url_err_mock.assert_not_called()
                    emit_err_mock.assert_called_once()
                    ev_name, ev_payload = emit_err_mock.call_args[0]
                    self.assertEqual(ev_name, "toast")
                    self.assertEqual(ev_payload["type"], "warning")
                    self.assertEqual(ev_payload["title"], "Capture Proxy Unavailable")
                    self.assertNotIn("topSecret99", ev_payload["message"])

                # 2. Cross-thread AttachThreadInput wraps ReleaseCapture() when cur_tid != win_tid
                win._hwnd = 0x55AA1122
                call_seq: list[Any] = []
                fake_windll = SimpleNamespace(
                    kernel32=SimpleNamespace(GetCurrentThreadId=lambda: 777),
                    user32=SimpleNamespace(
                        GetWindowThreadProcessId=lambda hwnd, lpdw: 888,
                        AttachThreadInput=lambda id_attach, id_to, f_attach: (
                            call_seq.append(("attach", int(id_attach), int(id_to), int(f_attach))),
                            1,
                        )[1],
                        ReleaseCapture=lambda: (call_seq.append("release"), 1)[1],
                        PostMessageW=lambda hwnd, msg, wp, lp: (
                            call_seq.append(("post", int(msg), int(wp))),
                            1,
                        )[1],
                    ),
                )
                with patch.object(ctypes, "windll", fake_windll, create=True):
                    win.start_move()
                    win.start_resize("nw")

                self.assertEqual(
                    call_seq,
                    [
                        ("attach", 777, 888, 1),
                        "release",
                        ("attach", 777, 888, 0),
                        ("post", ww_mod.WM_NCLBUTTONDOWN, ww_mod.HTCAPTION),
                        ("attach", 777, 888, 1),
                        "release",
                        ("attach", 777, 888, 0),
                        ("post", ww_mod.WM_NCLBUTTONDOWN, ww_mod.HTTOPLEFT),
                    ],
                )
            finally:
                win._shutdown_resources()

        # 3. WEBKIT_SHIM_JS double-click (e.detail >= 2) suppresses window_begin_drag & resolves AetherBridge.onResponse
        self.assertIn("_lastMouseDownDetail >= 2", ww_mod.WEBKIT_SHIM_JS)
        self.assertIn('"window_begin_drag"', ww_mod.WEBKIT_SHIM_JS)
        import shutil as _shutil

        node_bin = _shutil.which("node")
        if node_bin:
            js_harness = (
                "const listeners = {};\n"
                "global.window = global;\n"
                "window.innerWidth = 1200; window.innerHeight = 800;\n"
                "window.addEventListener = (ev, fn) => { (listeners['w:' + ev] ||= []).push(fn); };\n"
                "global.document = {\n"
                "  documentElement: { style: {}, classList: { contains: () => false } },\n"
                "  addEventListener: (ev, fn) => { (listeners['d:' + ev] ||= []).push(fn); }\n"
                "};\n"
                "const posted = []; const replies = [];\n"
                "window.pywebview = { api: { post_message: (m) => posted.push(m), start_resize: () => {} } };\n"
                "window.AetherBridge = { onResponse: (id, ok, d, e) => replies.push({ id, ok }) };\n"
                + ww_mod.WEBKIT_SHIM_JS
                + "\n"
                "for (const fn of listeners['d:mousedown']) fn({ button: 0, detail: 1, clientX: 200, clientY: 20 });\n"
                "window.webkit.messageHandlers.aether.postMessage(JSON.stringify({ reqId: 'r1', action: 'window_begin_drag' }));\n"
                "for (const fn of listeners['d:mousedown']) fn({ button: 0, detail: 2, clientX: 200, clientY: 20 });\n"
                "window.webkit.messageHandlers.aether.postMessage(JSON.stringify({ reqId: 'r2', action: 'window_begin_drag' }));\n"
                "setTimeout(() => {\n"
                "  console.log(JSON.stringify({ postedCount: posted.length, replies }));\n"
                "  process.exit(0);\n"
                "}, 25);\n"
            )
            res = subprocess.run([node_bin, "-e", js_harness], capture_output=True, text=True, timeout=5.0, check=True)
            parsed = json.loads(res.stdout.strip())
            self.assertEqual(parsed["postedCount"], 1)
            self.assertEqual(parsed["replies"], [{"id": "r2", "ok": True}])


class TestWindowsPackagingArtifactsAndGiFreeImports(unittest.TestCase):
    """Validates aether.ico binary structure, PyInstaller spec, Inno Setup script, PowerShell builder & gi-free imports."""

    def test_aether_ico_multiframe_binary_validity(self) -> None:
        ico_path = REPO_ROOT / "assets" / "icons" / "aether.ico"
        self.assertTrue(ico_path.is_file(), "assets/icons/aether.ico must exist")
        raw = ico_path.read_bytes()
        self.assertGreater(len(raw), 1024)
        reserved, ico_type, count = struct.unpack_from("<HHH", raw, 0)
        self.assertEqual(reserved, 0)
        self.assertEqual(ico_type, 1)
        self.assertEqual(count, 6)

        found_dims: set[tuple[int, int]] = set()
        for idx in range(count):
            w_b, h_b, _pal, _res, _planes, _bpp, size_b, offset_b = struct.unpack_from(
                "<BBBBHHII", raw, 6 + idx * 16
            )
            w = 256 if w_b == 0 else w_b
            h = 256 if h_b == 0 else h_b
            found_dims.add((w, h))
            self.assertLessEqual(offset_b + size_b, len(raw))
            frame = raw[offset_b : offset_b + size_b]
            # Each embedded frame is a valid PNG or DIB header
            self.assertTrue(frame.startswith(b"\x89PNG\r\n\x1a\n") or size_b >= 40)

        self.assertEqual(
            found_dims,
            {(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)},
        )

    def test_spec_iss_ps1_run_bat_and_requirements_windows(self) -> None:
        req_linux = {
            ln.strip()
            for ln in (REPO_ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        }
        req_win_lines = [
            ln.strip()
            for ln in (REPO_ROOT / "requirements-windows.txt").read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertTrue(req_linux.issubset(set(req_win_lines)))
        self.assertTrue(any(ln.startswith("pywebview") for ln in req_win_lines))

        run_bat = (REPO_ROOT / "run.bat").read_text(encoding="utf-8")
        self.assertIn("-m aether_dl.main", run_bat)
        self.assertIn('if /i "%~1"=="--version"', run_bat)
        self.assertNotIn("for %%A in (%*)", run_bat)

        entry_py = (REPO_ROOT / "scripts" / "pyinstaller_entry.py").read_text(encoding="utf-8")
        self.assertTrue(entry_py.startswith("# SPDX-License-Identifier: GPL-3.0-or-later\n"))
        self.assertIn("freeze_support()", entry_py)
        self.assertIn("_ensure_valid_stdio()", entry_py)
        self.assertIn("AttachConsole", entry_py)
        ast.parse(entry_py)

        spec_text = (REPO_ROOT / "aether_dl.spec").read_text(encoding="utf-8")
        ast.parse(spec_text)
        for expected in (
            "aether_dl/ui",
            "assets/icons",
            "LICENSE",
            "NOTICE",
            "aether.ico",
            "console=False",
            "collect_all",
            "copy_metadata",
            "certifi",
            "pythonnet",
            "clr_loader",
            "binaries=bundled_binaries",
        ):
            self.assertIn(expected, spec_text)

        iss_text = (REPO_ROOT / "scripts" / "installer.iss").read_text(encoding="utf-8")
        for expected_iss in (
            "PrivilegesRequired=lowest",
            "EncodeVer(6,3,0,0)",
            "x64compatible",
            "dev.n3k0ch1.AetherDL",
            "Software\\Classes\\magnet",
            "Software\\Classes\\.torrent",
            "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
            "..\\LICENSE",
            "..\\NOTICE",
            "..\\assets\\icons\\aether.ico",
        ):
            self.assertIn(expected_iss, iss_text)

        ps1_text = (REPO_ROOT / "scripts" / "build-windows.ps1").read_text(encoding="utf-8")
        for expected_ps1 in (
            "requirements-windows.txt",
            "aether_dl.spec",
            "windows-x64-portable.zip",
            "windows-x64-setup.exe",
            "installer.iss",
            "SHA256SUMS-windows.txt",
            '$ErrorActionPreference = "Continue"',
        ):
            self.assertIn(expected_ps1, ps1_text)

    def test_owned_modules_import_cleanly_without_gi_or_pywebview(self) -> None:
        code = (
            "import sys\n"
            "for m in ('gi', 'gi.repository', 'webview'):\n"
            "    sys.modules[m] = None\n"
            "import aether_dl.platform_utils\n"
            "import aether_dl.cookies\n"
            "import aether_dl.app_window\n"
            "import aether_dl.win_window\n"
            "import aether_dl.main\n"
            "print('IMPORT_OK')\n"
        )
        res = subprocess.run(
            [sys.executable, "-c", code],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=15.0,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("IMPORT_OK", res.stdout)

    def test_final_prerelease_windows_pyinstaller_hardening(self) -> None:
        import importlib.util
        import re as _re

        pywebview_ft_re = _re.compile(r"^([\w ]+)\((\*(?:\.(?:\w+|\*))*(?:;\*\.(?:\w+|\*))*)\)$")

        # 1. pywebview parse_file_type regex compliance across pick_text_file, pick_cookies_file & bare globs
        for sample_ft in ww_mod._normalize_pywebview_file_types(
            ["Link & Torrent Files (*.txt;*.urls;*.list;*.torrent)", "All files (*.*)"]
        ):
            self.assertRegex(sample_ft, pywebview_ft_re)
            self.assertNotIn("&", sample_ft)

        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "ft_test.db")
            fake_wv_win = _FakePyWebViewWindow()
            sample_txt = Path(tmp) / "urls.txt"
            sample_txt.write_text("https://example.org/a.bin\n", encoding="utf-8")
            fake_wv_win.dialog_result = (str(sample_txt),)

            win = ww_mod.WinAetherWindow(db=db, start_background_services=False)
            try:
                win._wv_window = fake_wv_win

                ev1 = threading.Event()
                win.pick_text_file(lambda _c, _f: ev1.set())
                self.assertTrue(ev1.wait(2.0))

                ev2 = threading.Event()
                win.pick_cookies_file(lambda _p: ev2.set())
                self.assertTrue(ev2.wait(2.0))

                ev3 = threading.Event()
                win.pick_file("Select", ["*.txt", "*.torrent"], lambda _c, _f: ev3.set())
                self.assertTrue(ev3.wait(2.0))

                self.assertEqual(len(fake_wv_win.dialog_calls), 3)
                for _dlg_mode, dlg_kwargs in fake_wv_win.dialog_calls:
                    ftypes = dlg_kwargs.get("file_types") or ()
                    self.assertTrue(len(ftypes) >= 1)
                    for ft in ftypes:
                        self.assertRegex(ft, pywebview_ft_re)

                # 2. GetAsyncKeyState guard in _post_nc_lbuttondown skips already-released clicks
                win._hwnd = 0x77889900
                released_calls: list[str] = []
                windll_released = SimpleNamespace(
                    user32=SimpleNamespace(
                        GetAsyncKeyState=lambda _vk: 0,
                        ReleaseCapture=lambda: (released_calls.append("release"), 1)[1],
                        PostMessageW=lambda *a: (released_calls.append("post"), 1)[1],
                    ),
                )
                with patch.object(ctypes, "windll", windll_released, create=True):
                    win.start_move()
                self.assertEqual(released_calls, [])

                held_calls: list[str] = []
                windll_held = SimpleNamespace(
                    user32=SimpleNamespace(
                        GetAsyncKeyState=lambda vk: 0x8000 if vk == 0x01 else 0,
                        ReleaseCapture=lambda: (held_calls.append("release"), 1)[1],
                        PostMessageW=lambda *a: (held_calls.append("post"), 1)[1],
                    ),
                )
                with patch.object(ctypes, "windll", windll_held, create=True):
                    win.start_move()
                self.assertEqual(held_calls, ["release", "post"])
            finally:
                win._shutdown_resources()

            # 3. Frozen PyInstaller relaunch sets PYINSTALLER_RESET_ENVIRONMENT=1
            with (
                patch.object(sys, "frozen", True, create=True),
                patch.object(sys, "executable", "C:\\Program Files\\AetherDL\\AetherDL.exe"),
                patch("subprocess.Popen") as popen_frozen,
            ):
                ww_mod.spawn_windows_relaunch()
                popen_frozen.assert_called_once()
                self.assertEqual(popen_frozen.call_args[0][0], ["C:\\Program Files\\AetherDL\\AetherDL.exe"])
                self.assertEqual(popen_frozen.call_args[1]["env"].get("PYINSTALLER_RESET_ENVIRONMENT"), "1")

            # 4. Localhost server explicit image/png MIME & backslash/colon path rejection
            srv = ww_mod._LocalHostBridgeServer(
                on_handoff=lambda _a: None,
                instance_path=Path(tmp) / "inst.json",
            )
            srv.start()
            try:
                conn = ww_mod.http.client.HTTPConnection("127.0.0.1", srv.port, timeout=3.0)
                try:
                    conn.request("GET", f"/{srv.ui_token}/assets/icons/64.png")
                    resp = conn.getresponse()
                    _ = resp.read()
                    self.assertEqual(resp.status, 200)
                    self.assertEqual(resp.getheader("Content-Type"), "image/png")

                    conn.request("GET", f"/{srv.ui_token}/assets/icons%5C64.png")
                    resp_bs = conn.getresponse()
                    _ = resp_bs.read()
                    self.assertEqual(resp_bs.status, 404)
                finally:
                    conn.close()
            finally:
                srv.stop()

            # 5. platform_utils passes stdin=subprocess.DEVNULL on Windows subprocess launches
            f_vid = Path(tmp) / "clip.mp4"
            f_vid.write_bytes(b"mp4")
            with patch.object(sys, "platform", "win32"), patch("subprocess.Popen") as popen_rev:
                self.assertTrue(pu_mod.reveal_in_file_manager(f_vid))
                self.assertIs(popen_rev.call_args[1].get("stdin"), subprocess.DEVNULL)

            # 6. pyinstaller_entry._ensure_valid_stdio replaces None stdio streams safely
            spec = importlib.util.spec_from_file_location(
                "_aether_pyi_entry_test", REPO_ROOT / "scripts" / "pyinstaller_entry.py"
            )
            assert spec is not None and spec.loader is not None
            entry_mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(entry_mod)
            orig_in, orig_out, orig_err = sys.stdin, sys.stdout, sys.stderr
            opened_streams: list[Any] = []
            try:
                sys.stdin = None  # type: ignore[assignment]
                sys.stdout = None  # type: ignore[assignment]
                sys.stderr = None  # type: ignore[assignment]
                with patch.object(sys, "argv", ["AetherDL.exe"]):
                    entry_mod._ensure_valid_stdio()
                opened_streams.extend([sys.stdin, sys.stdout, sys.stderr])
                self.assertIsNotNone(sys.stdin)
                self.assertIsNotNone(sys.stdout)
                self.assertIsNotNone(sys.stderr)
            finally:
                sys.stdin, sys.stdout, sys.stderr = orig_in, orig_out, orig_err
                for st in opened_streams:
                    if st is not None and st not in (orig_in, orig_out, orig_err):
                        try:
                            st.close()
                        except Exception:
                            pass


if __name__ == "__main__":
    unittest.main()
