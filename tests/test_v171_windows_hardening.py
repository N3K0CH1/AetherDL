# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""v1.7.1 Windows 10/11 64-bit ctypes, frameless 8-edge resize, IsZoomed sync, deno bundling & lock resilience tests."""

from __future__ import annotations

import ctypes
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from aether_dl import APP_ID, APP_NAME
from aether_dl import cookies as ck_mod
from aether_dl import main as main_mod
from aether_dl import platform_utils as pu_mod
from aether_dl import win_window as ww_mod
from aether_dl.database import Database


class _EventHook:
    def __init__(self) -> None:
        self.handlers: list[Any] = []

    def __iadd__(self, fn: Any) -> "_EventHook":
        self.handlers.append(fn)
        return self

    def fire(self, *args: object) -> None:
        for fn in list(self.handlers):
            fn(*args)


class _StubWebViewWindow:
    def __init__(self, hwnd: int = 0x00007FF812345678) -> None:
        self.evaluated: list[str] = []
        self.maximized_calls = 0
        self.restored_calls = 0
        self.minimized_calls = 0
        self.destroyed_calls = 0
        self.native = SimpleNamespace(Handle=SimpleNamespace(ToInt64=lambda: hwnd))
        self.events = SimpleNamespace(
            before_load=_EventHook(),
            loaded=_EventHook(),
            maximized=_EventHook(),
            restored=_EventHook(),
            resized=_EventHook(),
            closed=_EventHook(),
        )

    def evaluate_js(self, code: str) -> None:
        self.evaluated.append(code)

    def maximize(self) -> None:
        self.maximized_calls += 1

    def restore(self) -> None:
        self.restored_calls += 1

    def minimize(self) -> None:
        self.minimized_calls += 1

    def destroy(self) -> None:
        self.destroyed_calls += 1


class TestV171Windows64BitCtypesAudit(unittest.TestCase):
    """Proves every Win32 ctypes call preserves full 64-bit pointers/handles (> 0x7FFFFFFF) via real CFUNCTYPE."""

    def test_64bit_cfuncptr_handles_pointers_and_hwnds_without_truncation(self) -> None:
        high_hwnd = 0x00007FF89ABCDEF0
        high_fg_hwnd = 0x00007FF811223344
        high_mutex = 0x00007FF8CAFEBEEF
        high_hglobal = 0x000001F487654321  # bit 31 = 1 (would sign-truncate to negative 32-bit int without restype!)

        recorded: dict[str, Any] = {}

        # 1. AppUserModelID + Named Mutex (CreateMutexW / CloseHandle) + DwmSetWindowAttribute
        fn_aumid = ctypes.CFUNCTYPE(ctypes.c_int32, ctypes.c_wchar_p)(
            lambda app_id: (recorded.__setitem__("aumid", app_id), 0)[1]
        )
        fn_create_mutex = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p)(
            lambda attr, own, name: (recorded.__setitem__("mutex_name", name), high_mutex)[1]
        )
        fn_close_handle = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p)(
            lambda h: (recorded.__setitem__("closed_mutex", int(h or 0)), 1)[1]
        )
        dwm_seen: list[tuple[int, int, int]] = []
        fn_dwm_set = ctypes.CFUNCTYPE(
            ctypes.c_int32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32
        )(
            lambda hwnd, attr, val_ptr, sz: (
                dwm_seen.append(
                    (
                        int(hwnd or 0),
                        int(attr),
                        int(ctypes.cast(val_ptr, ctypes.POINTER(ctypes.c_int32)).contents.value),
                    )
                ),
                0,
            )[1]
        )

        # 2. Clipboard roundtrip backed by a real 64-bit ctypes buffer + >0x7FFFFFFF HGLOBAL handle
        clip_storage = ctypes.create_string_buffer(4096)
        clip_addr = ctypes.addressof(clip_storage)
        self.assertEqual(ctypes.sizeof(ctypes.c_void_p), 8)
        self.assertGreater(clip_addr, 0)
        self.assertGreater(high_hglobal, 0x7FFFFFFF)
        clip_meta = {"len": 0, "handle": 0, "locked": 0, "unlocked": 0, "emptied": 0, "closed": 0}

        fn_fmt_avail = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_uint32)(lambda fmt: 1 if fmt == ww_mod.CF_UNICODETEXT else 0)
        fn_open_cb = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p)(lambda h: 1)
        fn_close_cb = ctypes.CFUNCTYPE(ctypes.c_int)(lambda: (clip_meta.__setitem__("closed", clip_meta["closed"] + 1), 1)[1])
        fn_empty_cb = ctypes.CFUNCTYPE(ctypes.c_int)(lambda: (clip_meta.__setitem__("emptied", clip_meta["emptied"] + 1), 1)[1])
        fn_galloc = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_uint32, ctypes.c_size_t)(
            lambda flags, nbytes: (clip_meta.__setitem__("len", int(nbytes)), high_hglobal)[1]
        )
        fn_gsize = ctypes.CFUNCTYPE(ctypes.c_size_t, ctypes.c_void_p)(
            lambda h: clip_meta["len"] if int(h or 0) == high_hglobal else 0
        )
        fn_glock = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p)(
            lambda h: (
                clip_meta.__setitem__("locked", int(h or 0)),
                clip_addr if int(h or 0) == high_hglobal else 0,
            )[1]
        )
        fn_gunlock = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p)(
            lambda h: (clip_meta.__setitem__("unlocked", int(h or 0)), 0)[1]
        )
        fn_gfree = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p)(lambda h: 0)
        fn_set_cb = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p)(
            lambda fmt, h: (clip_meta.__setitem__("handle", int(h or 0)), int(h or 0))[1]
        )
        fn_get_cb = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_uint32)(
            lambda fmt: clip_meta["handle"] if fmt == ww_mod.CF_UNICODETEXT else 0
        )
        fn_clip_seq = ctypes.CFUNCTYPE(ctypes.c_uint32)(lambda: 0xF0001234)

        # 3. Window management, FindWindowW, IsZoomed, GetForegroundWindow, PostMessageW (all 8 edges)
        my_pid = os.getpid()
        fn_find_w = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p)(
            lambda cls, title: high_hwnd if title == APP_NAME else 0
        )

        def _c_get_win_tid(hwnd: int | None, lpdw_pid: int | None) -> int:
            h_val = int(hwnd or 0)
            if lpdw_pid:
                ctypes.cast(lpdw_pid, ctypes.POINTER(ctypes.c_uint32)).contents.value = my_pid
            return 9001 if h_val == high_hwnd else 9002

        fn_get_win_tid = ctypes.CFUNCTYPE(ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p)(_c_get_win_tid)
        fn_get_cur_tid = ctypes.CFUNCTYPE(ctypes.c_uint32)(lambda: 7001)
        attach_calls: list[tuple[int, int, int]] = []
        fn_attach_tid = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_int)(
            lambda t1, t2, flag: (attach_calls.append((int(t1), int(t2), int(flag))), 1)[1]
        )
        fn_get_fg = ctypes.CFUNCTYPE(ctypes.c_void_p)(lambda: high_fg_hwnd)
        fn_is_iconic = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p)(
            lambda h: 1 if int(h or 0) == high_hwnd else 0
        )
        fn_is_zoomed = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p)(
            lambda h: 0
        )
        shown_calls: list[tuple[int, int]] = []
        fn_show_win = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_int)(
            lambda h, cmd: (shown_calls.append((int(h or 0), int(cmd))), 1)[1]
        )
        fg_set_calls: list[int] = []
        fn_set_fg = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p)(
            lambda h: (fg_set_calls.append((int(h or 0))), 1)[1]
        )
        fn_async_key = ctypes.CFUNCTYPE(ctypes.c_short, ctypes.c_int)(
            lambda vk: -32768 if vk == 0x01 else 0  # signed 16-bit 0x8000 (-32768)
        )
        fn_rel_cap = ctypes.CFUNCTYPE(ctypes.c_int)(lambda: 1)
        posted_msgs: list[tuple[int, int, int, int]] = []
        fn_post_msg = ctypes.CFUNCTYPE(
            ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_size_t, ctypes.c_ssize_t
        )(
            lambda h, msg, wp, lp: (posted_msgs.append((int(h or 0), int(msg), int(wp), int(lp))), 1)[1]
        )

        c_windll = SimpleNamespace(
            shell32=SimpleNamespace(SetCurrentProcessExplicitAppUserModelID=fn_aumid),
            dwmapi=SimpleNamespace(DwmSetWindowAttribute=fn_dwm_set),
            kernel32=SimpleNamespace(
                CreateMutexW=fn_create_mutex,
                CloseHandle=fn_close_handle,
                GlobalAlloc=fn_galloc,
                GlobalSize=fn_gsize,
                GlobalLock=fn_glock,
                GlobalUnlock=fn_gunlock,
                GlobalFree=fn_gfree,
                GetCurrentThreadId=fn_get_cur_tid,
            ),
            user32=SimpleNamespace(
                IsClipboardFormatAvailable=fn_fmt_avail,
                OpenClipboard=fn_open_cb,
                CloseClipboard=fn_close_cb,
                EmptyClipboard=fn_empty_cb,
                SetClipboardData=fn_set_cb,
                GetClipboardData=fn_get_cb,
                GetClipboardSequenceNumber=fn_clip_seq,
                FindWindowW=fn_find_w,
                GetWindowThreadProcessId=fn_get_win_tid,
                AttachThreadInput=fn_attach_tid,
                GetForegroundWindow=fn_get_fg,
                IsIconic=fn_is_iconic,
                IsZoomed=fn_is_zoomed,
                ShowWindow=fn_show_win,
                SetForegroundWindow=fn_set_fg,
                GetAsyncKeyState=fn_async_key,
                ReleaseCapture=fn_rel_cap,
                PostMessageW=fn_post_msg,
            ),
        )

        with patch.object(ctypes, "windll", c_windll, create=True):
            self.assertTrue(ww_mod.set_windows_app_user_model_id(APP_ID))
            self.assertEqual(recorded["aumid"], APP_ID)

            m_handle = ww_mod.acquire_windows_app_mutex()
            self.assertEqual(m_handle, high_mutex)
            self.assertEqual(recorded["mutex_name"], ww_mod.AETHER_WIN32_MUTEX_NAME)
            self.assertTrue(ww_mod.release_windows_app_mutex(m_handle))
            self.assertEqual(recorded["closed_mutex"], high_mutex)

            self.assertTrue(ww_mod.apply_win11_dwm_attributes(high_hwnd, dark_mode=True, rounded=True))
            self.assertEqual(
                dwm_seen,
                [
                    (high_hwnd, ww_mod.DWMWA_USE_IMMERSIVE_DARK_MODE, 1),
                    (high_hwnd, ww_mod.DWMWA_WINDOW_CORNER_PREFERENCE, ww_mod.DWMWCP_ROUND),
                ],
            )

            sample_url = "https://cdn.example.org/AetherDL-1.7.1-x64.exe?sig=abc&icon=🚀"
            self.assertTrue(ww_mod.win32_write_clipboard_unicode(sample_url))
            self.assertEqual(clip_meta["locked"], high_hglobal)
            self.assertEqual(clip_meta["unlocked"], high_hglobal)
            self.assertEqual(clip_meta["handle"], high_hglobal)
            self.assertEqual(ww_mod.win32_read_clipboard_unicode(), sample_url)
            self.assertEqual(ww_mod._win32_clipboard_seq(), 0xF0001234)

            with tempfile.TemporaryDirectory() as tmp:
                db = Database(Path(tmp) / "c64.db")
                win: ww_mod.WinAetherWindow | None = None
                try:
                    win = ww_mod.WinAetherWindow(db=db, start_background_services=False)
                    # Resolve 64-bit HWND via FindWindowW + GetWindowThreadProcessId
                    self.assertEqual(win._resolve_hwnd(), high_hwnd)
                    self.assertIs(ww_mod.win32_is_window_maximized(high_hwnd), False)

                    # focus_window attaches to 64-bit foreground window thread & restores iconic 64-bit HWND
                    win.focus_window()
                    self.assertEqual(shown_calls, [(high_hwnd, ww_mod.SW_RESTORE)])
                    self.assertEqual(fg_set_calls, [high_hwnd])
                    self.assertIn((7001, 9002, 1), attach_calls)
                    self.assertIn((7001, 9002, 0), attach_calls)

                    # Move + all 8 resize directions preserve full 64-bit HWND
                    win.window_begin_drag()
                    expected_edges = [
                        ("n", ww_mod.HTTOP),
                        ("s", ww_mod.HTBOTTOM),
                        ("w", ww_mod.HTLEFT),
                        ("e", ww_mod.HTRIGHT),
                        ("nw", ww_mod.HTTOPLEFT),
                        ("ne", ww_mod.HTTOPRIGHT),
                        ("sw", ww_mod.HTBOTTOMLEFT),
                        ("se", ww_mod.HTBOTTOMRIGHT),
                    ]
                    for edge_name, _ht in expected_edges:
                        win.window_begin_resize(edge_name)

                    self.assertEqual(
                        posted_msgs,
                        [
                            (high_hwnd, ww_mod.WM_NCLBUTTONDOWN, ww_mod.HTCAPTION, 0),
                            *[(high_hwnd, ww_mod.WM_NCLBUTTONDOWN, ht, 0) for _e, ht in expected_edges],
                        ],
                    )
                finally:
                    if win is not None:
                        win._shutdown_resources()
                    db.close()

    def test_64bit_known_folder_cotaskmemfree_and_pyinstaller_entry_attach_console(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dl_dir = Path(tmp) / "Win64Downloads"
            dl_dir.mkdir()
            wbuf = ctypes.create_unicode_buffer(str(dl_dir))
            wbuf_addr = ctypes.addressof(wbuf)
            self.assertEqual(ctypes.sizeof(ctypes.c_void_p), 8)
            self.assertGreater(wbuf_addr, 0)
            freed_addrs: list[int] = []

            @ctypes.CFUNCTYPE(
                ctypes.c_int32,
                ctypes.POINTER(pu_mod._GUID),
                ctypes.c_uint32,
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_wchar_p),
            )
            def _c_shget(_rfid: Any, _flags: int, _tok: int | None, ppsz: Any) -> int:
                ctypes.cast(ppsz, ctypes.POINTER(ctypes.c_void_p))[0] = wbuf_addr
                return 0

            @ctypes.CFUNCTYPE(None, ctypes.c_void_p)
            def _c_cotask_free(ptr: int | None) -> None:
                freed_addrs.append(int(ptr or 0))

            c_windll = SimpleNamespace(
                shell32=SimpleNamespace(SHGetKnownFolderPath=_c_shget),
                ole32=SimpleNamespace(CoTaskMemFree=_c_cotask_free),
            )
            with (
                patch.object(sys, "platform", "win32"),
                patch.object(ctypes, "windll", c_windll, create=True),
            ):
                resolved = pu_mod.xdg_download_dir()
                self.assertEqual(resolved, dl_dir)
                self.assertEqual(freed_addrs, [wbuf_addr])
                # Also verify CoTaskMemFree CFUNCTYPE directly preserves >0x7FFFFFFF 64-bit address without overflow
                high_cotask_ptr = 0x00007FF899887766
                _c_cotask_free(ctypes.c_void_p(high_cotask_ptr))
                self.assertEqual(freed_addrs[-1], high_cotask_ptr)

            # pyinstaller_entry._ensure_valid_stdio with real 64-bit CFUNCTYPE for GetStdHandle/AttachConsole
            spec = importlib.util.spec_from_file_location(
                "_aether_pyi_entry_v171", REPO_ROOT / "scripts" / "pyinstaller_entry.py"
            )
            assert spec is not None and spec.loader is not None
            entry_mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(entry_mod)

            attached_pids: list[int] = []
            fn_get_std = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_uint32)(lambda _id: 0)
            fn_get_ftype = ctypes.CFUNCTYPE(ctypes.c_uint32, ctypes.c_void_p)(lambda _h: 0)
            fn_attach_con = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_uint32)(
                lambda pid: (attached_pids.append(int(pid)), 0)[1]
            )
            entry_windll = SimpleNamespace(
                kernel32=SimpleNamespace(
                    GetStdHandle=fn_get_std,
                    GetFileType=fn_get_ftype,
                    AttachConsole=fn_attach_con,
                )
            )
            orig_in, orig_out, orig_err = sys.stdin, sys.stdout, sys.stderr
            opened: list[Any] = []
            try:
                sys.stdin = None  # type: ignore[assignment]
                sys.stdout = None  # type: ignore[assignment]
                sys.stderr = None  # type: ignore[assignment]
                with (
                    patch.object(sys, "platform", "win32"),
                    patch.object(sys, "argv", ["AetherDL.exe", "--version"]),
                    patch.object(ctypes, "windll", entry_windll, create=True),
                ):
                    entry_mod._ensure_valid_stdio()
                opened.extend([sys.stdin, sys.stdout, sys.stderr])
                self.assertEqual(attached_pids, [0xFFFFFFFF])
                self.assertIsNotNone(sys.stdout)
            finally:
                sys.stdin, sys.stdout, sys.stderr = orig_in, orig_out, orig_err
                for st in opened:
                    if st is not None and st not in (orig_in, orig_out, orig_err):
                        try:
                            st.close()
                        except Exception:
                            pass

    def test_mocked_wstring_at_and_readonly_callable_compatibility(self) -> None:
        """Read-only callables without writable .argtypes and patched ctypes.wstring_at both work cleanly."""
        synthetic_ptr = 0x00007FF899990000

        class _SlottedFn:
            __slots__ = ("_ret",)

            def __init__(self, ret: Any) -> None:
                self._ret = ret

            def __call__(self, *_args: Any) -> Any:
                return self._ret

        mock_windll = SimpleNamespace(
            user32=SimpleNamespace(
                IsClipboardFormatAvailable=_SlottedFn(1),
                OpenClipboard=_SlottedFn(1),
                GetClipboardData=_SlottedFn(ctypes.c_void_p(0x00007FF877770000)),
                CloseClipboard=_SlottedFn(1),
            ),
            kernel32=SimpleNamespace(
                GlobalLock=_SlottedFn(ctypes.c_void_p(synthetic_ptr)),
                GlobalUnlock=_SlottedFn(0),
            ),
        )
        with (
            patch.object(ctypes, "windll", mock_windll, create=True),
            patch.object(ctypes, "wstring_at", return_value="https://mocked.example/file.bin") as ws_mock,
        ):
            self.assertEqual(ww_mod.win32_read_clipboard_unicode(), "https://mocked.example/file.bin")
            ws_mock.assert_called_once_with(synthetic_ptr)


class TestV171FramelessResizeAndMaximizeSync(unittest.TestCase):
    """Tests 8-edge resize DOM hit-zones, Fitts's-law maximized suppression, window-controls clearance & IsZoomed sync."""

    @staticmethod
    def _run_js_dom_harness(harness_body: str) -> dict[str, Any]:
        """Execute JS harness in JavaScriptCore 6.0 (including check_syntax) or deno/node fallback."""
        try:
            import gi

            gi.require_version("JavaScriptCore", "6.0")
            from gi.repository import JavaScriptCore as JSC

            ctx = JSC.Context.new()
            syn_res, syn_exc = ctx.check_syntax(
                ww_mod.WEBKIT_SHIM_JS,
                len(ww_mod.WEBKIT_SHIM_JS.encode("utf-8")),
                JSC.CheckSyntaxMode.SCRIPT,
                "webkit_shim.js",
                1,
            )
            if int(syn_res) != 0 or syn_exc is not None:
                raise AssertionError(f"JSC syntax error in WEBKIT_SHIM_JS: {syn_res} {syn_exc}")
            jsc_script = (
                "var setInterval = function(){ return 1; };\n"
                "var clearInterval = function(){};\n"
                "var setTimeout = function(fn){ fn(); return 1; };\n"
                "var console = { error: function(){}, log: function(){} };\n"
                "(function(){\n"
                + harness_body
                + "\nreturn JSON.stringify(__HARNESS_RESULT__);\n})()"
            )
            res_val = ctx.evaluate(jsc_script, -1)
            exc = ctx.get_exception()
            if exc is not None:
                raise AssertionError(f"JSC runtime exception: {exc.to_string()}")
            return json.loads(res_val.to_string())
        except ImportError:
            pass

        def _safe_which_bin(cmd: str) -> str | None:
            try:
                return shutil.which(cmd)
            except AttributeError:
                return None

        exe_dir = Path(sys.executable).parent
        pref_dir = Path(sys.prefix)
        deno_candidates = [
            str(exe_dir / "deno"),
            str(exe_dir / "deno.exe"),
            str(exe_dir / "Scripts" / "deno.exe"),
            str(pref_dir / "bin" / "deno"),
            str(pref_dir / "Scripts" / "deno.exe"),
            _safe_which_bin("deno") or "",
        ]
        deno_bin = next((c for c in deno_candidates if c and os.path.isfile(c)), "")
        if deno_bin:
            script = (
                harness_body
                + "\nconsole.log(JSON.stringify(__HARNESS_RESULT__));\n"
                + "if (typeof Deno !== 'undefined' && typeof Deno.exit === 'function') Deno.exit(0);\n"
            )
            proc = subprocess.run([deno_bin, "eval", script], capture_output=True, text=True, timeout=8.0, check=True)
            return json.loads(proc.stdout.strip())

        node_bin = _safe_which_bin("node")
        if node_bin:
            script = harness_body + "\nconsole.log(JSON.stringify(__HARNESS_RESULT__));\nprocess.exit(0);\n"
            proc = subprocess.run([node_bin, "-e", script], capture_output=True, text=True, timeout=8.0, check=True)
            return json.loads(proc.stdout.strip())

        raise AssertionError("Neither JavaScriptCore 6.0, deno, nor node was found to execute JS harness")

    def test_webkit_shim_injects_8_resize_zones_respects_controls_and_maximized(self) -> None:
        harness = (
            r"""
const winListeners = {};
const docListeners = {};
const headNodes = [];
const bodyNodes = [];
let wcRect = { left: 1180, top: 21, right: 1298, bottom: 51, width: 118, height: 30 };

function makeEl(tag) {
  const el = {
    tagName: tag.toUpperCase(),
    id: "",
    className: "",
    textContent: "",
    style: {},
    dataset: {},
    attrs: {},
    listeners: {},
    setAttribute(k, v) {
      this.attrs[k] = String(v);
      if (k === "data-resize-edge") this.dataset.resizeEdge = String(v);
    },
    addEventListener(ev, fn) {
      (this.listeners[ev] ||= []).push(fn);
    },
    dispatch(ev, payload) {
      for (const fn of (this.listeners[ev] || [])) fn(payload);
    }
  };
  return el;
}

const classSet = new Set();
const docEl = {
  nodeType: 1,
  style: {},
  dataset: { platform: "linux" },
  classList: {
    contains: (c) => classSet.has(c),
    add: (c) => classSet.add(c),
    remove: (c) => classSet.delete(c),
    toggle: (c, force) => {
      const on = force === undefined ? !classSet.has(c) : !!force;
      if (on) classSet.add(c); else classSet.delete(c);
      return on;
    }
  }
};

globalThis.window = globalThis;
window.innerWidth = 1320;
window.innerHeight = 860;
window.addEventListener = (ev, fn) => { (winListeners[ev] ||= []).push(fn); };

globalThis.document = {
  documentElement: docEl,
  head: { appendChild: (n) => headNodes.push(n) },
  body: { appendChild: (n) => bodyNodes.push(n) },
  createElement: makeEl,
  getElementById: (id) => [...headNodes, ...bodyNodes].find((n) => n.id === id) || null,
  querySelector: (sel) => {
    if (sel === ".aether-win-resize-zone") {
      return bodyNodes.find((n) => n.className === "aether-win-resize-zone") || null;
    }
    if (sel === ".window-controls") {
      return { getBoundingClientRect: () => wcRect };
    }
    return null;
  },
  addEventListener: (ev, fn) => { (docListeners[ev] ||= []).push(fn); }
};

const posted = [];
window.pywebview = { api: { post_message: (raw) => posted.push(JSON.parse(raw)) } };
"""
            + "\n"
            + ww_mod.WEBKIT_SHIM_JS
            + "\n"
            + r"""
const styleNode = headNodes.find((n) => n.id === "aether-win-resize-style");
const edges = bodyNodes.map((z) => z.dataset.resizeEdge);

// 1. Primary mousedown on all 8 resize zones triggers window_begin_resize({edge})
for (const z of bodyNodes) {
  let prevented = false;
  let stopped = false;
  z.dispatch("mousedown", {
    button: 0,
    clientX: 2,
    clientY: 2,
    preventDefault: () => { prevented = true; },
    stopPropagation: () => { stopped = true; }
  });
  if (!prevented || !stopped) throw new Error("Expected preventDefault & stopPropagation on " + z.dataset.resizeEdge);
}
// Right-click (button 2) must be ignored
bodyNodes[0].dispatch("mousedown", { button: 2, clientX: 2, clientY: 2 });

// 2. Maximized mode suppresses resize initiation completely (Fitts's-law screen edge safety)
window.__aetherSetMaximizedState(true);
const afterMaxDataset = docEl.dataset.maximized;
const afterMaxClass = docEl.classList.contains("is-maximized");
const countBeforeMaxClick = posted.length;
for (const z of bodyNodes) {
  z.dispatch("mousedown", { button: 0, clientX: 1319, clientY: 0, preventDefault() {}, stopPropagation() {} });
}
const countAfterMaxClick = posted.length;

// 3. Restore + top-right window-controls overlap clearance guard
window.__aetherSetMaximizedState(false);
const afterRestoreDataset = docEl.dataset.maximized;
wcRect = { left: 1200, top: 0, right: 1320, bottom: 36, width: 120, height: 36 };
for (const fn of (winListeners["resize"] || [])) fn();
const zN = bodyNodes.find((z) => z.dataset.resizeEdge === "n");
const zE = bodyNodes.find((z) => z.dataset.resizeEdge === "e");
const zNe = bodyNodes.find((z) => z.dataset.resizeEdge === "ne");
const clearance = { nRight: zN.style.right, eTop: zE.style.top, neDisplay: zNe.style.display };

// Click inside .window-controls bounding box is never hijacked even if dispatched on a zone
const beforeControlsClick = posted.length;
zN.dispatch("mousedown", { button: 0, clientX: 1310, clientY: 10, preventDefault() {}, stopPropagation() {} });
const afterControlsClick = posted.length;

const __HARNESS_RESULT__ = {
  platform: docEl.dataset.platform,
  hasStyle: !!styleNode,
  css: styleNode ? styleNode.textContent : "",
  edges,
  posted,
  afterMaxDataset,
  afterMaxClass,
  countBeforeMaxClick,
  countAfterMaxClick,
  afterRestoreDataset,
  clearance,
  beforeControlsClick,
  afterControlsClick
};
"""
        )

        out = self._run_js_dom_harness(harness)

        self.assertEqual(out["platform"], "windows")
        self.assertTrue(out["hasStyle"])
        css = out["css"]
        for needle in (
            "position:fixed",
            "z-index:9998",
            "height:5px;cursor:ns-resize",
            "width:5px;cursor:ew-resize",
            "width:10px;height:10px;cursor:nwse-resize",
            "width:10px;height:10px;cursor:nesw-resize",
            "html.is-maximized .aether-win-resize-zone",
            "html[data-maximized='true'] .aether-win-resize-zone",
            "display:none!important",
        ):
            self.assertIn(needle, css)

        self.assertEqual(sorted(out["edges"]), sorted(["n", "s", "e", "w", "nw", "ne", "sw", "se"]))
        self.assertEqual(len(out["posted"]), 8)
        self.assertEqual(
            [(m["action"], m["payload"]["edge"]) for m in out["posted"]],
            [("window_begin_resize", e) for e in ["n", "s", "e", "w", "nw", "ne", "sw", "se"]],
        )
        self.assertEqual(out["afterMaxDataset"], "true")
        self.assertTrue(out["afterMaxClass"])
        self.assertEqual(out["countBeforeMaxClick"], out["countAfterMaxClick"])
        self.assertEqual(out["afterRestoreDataset"], "false")
        self.assertEqual(out["clearance"], {"nRight": "124px", "eTop": "40px", "neDisplay": "none"})
        self.assertEqual(out["beforeControlsClick"], out["afterControlsClick"])

    def test_js_api_window_begin_resize_and_aero_snap_iszoomed_state_sync(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "max_sync.db")
            high_hwnd = 0x00007FF855667788
            stub_wv = _StubWebViewWindow(hwnd=high_hwnd)
            fake_webview = SimpleNamespace(
                create_window=MagicMock(return_value=stub_wv),
                start=MagicMock(),
            )

            zoom_state = {"zoomed": 0}
            dwm_corners: list[int] = []
            nc_posts: list[int] = []

            def _dwm_set(hwnd: Any, attr: int, val_ptr: Any, _sz: int) -> int:
                self.assertEqual(ww_mod._ptr_val(hwnd), high_hwnd)
                if int(attr) == ww_mod.DWMWA_WINDOW_CORNER_PREFERENCE:
                    v = ctypes.cast(val_ptr, ctypes.POINTER(ctypes.c_int32)).contents.value
                    dwm_corners.append(int(v))
                return 0

            fake_windll = SimpleNamespace(
                dwmapi=SimpleNamespace(DwmSetWindowAttribute=_dwm_set),
                user32=SimpleNamespace(
                    IsZoomed=lambda h: zoom_state["zoomed"] if ww_mod._ptr_val(h) == high_hwnd else 0,
                    GetAsyncKeyState=lambda vk: 0x8000 if vk == 0x01 else 0,
                    ReleaseCapture=lambda: 1,
                    PostMessageW=lambda h, msg, wp, lp: (
                        nc_posts.append(int(wp)) if (ww_mod._ptr_val(h) == high_hwnd and int(msg) == ww_mod.WM_NCLBUTTONDOWN) else None,
                        1,
                    )[1],
                ),
            )

            with (
                patch.object(ww_mod, "webview", fake_webview),
                patch.object(ctypes, "windll", fake_windll, create=True),
            ):
                win: ww_mod.WinAetherWindow | None = None
                try:
                    win = ww_mod.WinAetherWindow(db=db, start_background_services=False)
                    win.create_webview_window("http://127.0.0.1:9000/ui")
                    stub_wv.events.loaded.fire()
                    self.assertIn(ww_mod.DWMWCP_ROUND, dwm_corners)

                    # 1. JS bridge post_message("window_begin_resize") triggers native HTBOTTOMLEFT resize + RPC reply
                    stub_wv.evaluated.clear()
                    win._js_api.post_message(
                        json.dumps({"reqId": "rz_1", "action": "window_begin_resize", "payload": {"edge": "sw"}})
                    )
                    self.assertEqual(nc_posts, [ww_mod.HTBOTTOMLEFT])
                    self.assertTrue(any("rz_1" in s and "onResponse" in s for s in stub_wv.evaluated))

                    # 2. Simulate OS Aero-Snap maximize (WM_SIZE -> events.resized while IsZoomed(hwnd) == 1)
                    dwm_corners.clear()
                    stub_wv.evaluated.clear()
                    with patch.object(win.bridge, "emit_event") as emit_mock:
                        zoom_state["zoomed"] = 1
                        stub_wv.events.resized.fire()
                        self.assertTrue(win._is_maximized)
                        self.assertEqual(dwm_corners, [ww_mod.DWMWCP_DONOTROUND])
                        self.assertTrue(any("__aetherSetMaximizedState(true)" in s for s in stub_wv.evaluated))
                        emit_mock.assert_called_once_with(
                            "window_state_changed",
                            {"maximized": True, "fullscreen": False, "tiled": False},
                        )

                        # Continuous resize event with unchanged IsZoomed == 1 does NOT spam duplicate events/DWM
                        stub_wv.events.resized.fire()
                        self.assertEqual(emit_mock.call_count, 1)
                        self.assertEqual(len(dwm_corners), 1)

                        # Resize requests are rejected while maximized
                        win.window_begin_resize("e")
                        self.assertEqual(nc_posts, [ww_mod.HTBOTTOMLEFT])

                        # 3. Simulate OS Aero-Snap drag-down restore (IsZoomed(hwnd) flips 1 -> 0 on resized)
                        stub_wv.evaluated.clear()
                        zoom_state["zoomed"] = 0
                        stub_wv.events.resized.fire()
                        self.assertFalse(win._is_maximized)
                        self.assertEqual(dwm_corners[-1], ww_mod.DWMWCP_ROUND)
                        self.assertTrue(any("__aetherSetMaximizedState(false)" in s for s in stub_wv.evaluated))
                        emit_mock.assert_called_with(
                            "window_state_changed",
                            {"maximized": False, "fullscreen": False, "tiled": False},
                        )

                        # 4. toggle_maximize() updates DWM corners, dataset.maximized, and window_state_changed
                        def _on_max() -> None:
                            zoom_state["zoomed"] = 1
                            stub_wv.maximized_calls += 1

                        def _on_restore() -> None:
                            zoom_state["zoomed"] = 0
                            stub_wv.restored_calls += 1

                        stub_wv.maximize = _on_max  # type: ignore[method-assign]
                        stub_wv.restore = _on_restore  # type: ignore[method-assign]

                        win.toggle_maximize()
                        self.assertTrue(win._is_maximized)
                        self.assertEqual(dwm_corners[-1], ww_mod.DWMWCP_DONOTROUND)

                        win.toggle_maximize()
                        self.assertFalse(win._is_maximized)
                        self.assertEqual(dwm_corners[-1], ww_mod.DWMWCP_ROUND)
                finally:
                    if win is not None:
                        win._shutdown_resources()
                    db.close()


class TestV171DenoBundlingCookiesAndInstaller(unittest.TestCase):
    """Tests deno.exe discovery & PyInstaller spec bundling, Windows cookie lock resilience, and installer.iss."""

    @staticmethod
    def _execute_spec_with_stubs() -> dict[str, Any]:
        spec_code = (REPO_ROOT / "aether_dl.spec").read_text(encoding="utf-8")
        fake_hooks = types.ModuleType("PyInstaller.utils.hooks")
        fake_hooks.collect_all = lambda _pkg: ([], [], [])  # type: ignore[attr-defined]
        fake_hooks.collect_data_files = lambda _pkg: []  # type: ignore[attr-defined]
        fake_hooks.collect_submodules = lambda _pkg: []  # type: ignore[attr-defined]
        fake_hooks.copy_metadata = lambda _dist: []  # type: ignore[attr-defined]

        fake_pyi = types.ModuleType("PyInstaller")
        fake_pyi_utils = types.ModuleType("PyInstaller.utils")

        captured: dict[str, Any] = {}

        def _fake_analysis(scripts: Any, **kwargs: Any) -> Any:
            captured["scripts"] = scripts
            captured.update(kwargs)
            return SimpleNamespace(pure=[], scripts=scripts, binaries=kwargs.get("binaries", []), datas=kwargs.get("datas", []))

        ns: dict[str, Any] = {
            "SPECPATH": str(REPO_ROOT),
            "Analysis": _fake_analysis,
            "PYZ": lambda pure: pure,
            "EXE": lambda *a, **kw: SimpleNamespace(args=a, kwargs=kw),
            "COLLECT": lambda *a, **kw: SimpleNamespace(args=a, kwargs=kw),
        }
        with patch.dict(
            sys.modules,
            {
                "PyInstaller": fake_pyi,
                "PyInstaller.utils": fake_pyi_utils,
                "PyInstaller.utils.hooks": fake_hooks,
            },
        ):
            exec(compile(spec_code, str(REPO_ROOT / "aether_dl.spec"), "exec"), ns)
        return captured

    def test_aether_dl_spec_and_build_ps1_bundle_deno_exe_across_venv_and_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # Case 1: deno.exe in sys.executable's Scripts directory
            py_root = root / "Python312"
            (py_root / "Scripts").mkdir(parents=True)
            fake_py = py_root / "python.exe"
            fake_py.write_bytes(b"MZ")
            scripts_deno = py_root / "Scripts" / "deno.exe"
            scripts_deno.write_bytes(b"MZ_DENO_SCRIPTS")

            with (
                patch.object(sys, "executable", str(fake_py)),
                patch.object(sys, "prefix", str(py_root)),
                patch("sysconfig.get_path", return_value=str(py_root / "Scripts")),
                patch("shutil.which", return_value=None),
                patch.dict(sys.modules, {"deno": None}),
            ):
                cap1 = self._execute_spec_with_stubs()
                self.assertIn((str(scripts_deno.resolve()), "bin"), cap1["binaries"])

            # Case 2: deno.exe in sys.executable's bin directory
            scripts_deno.unlink()
            (py_root / "bin").mkdir(parents=True)
            bin_deno = py_root / "bin" / "deno.exe"
            bin_deno.write_bytes(b"MZ_DENO_BIN")

            with (
                patch.object(sys, "executable", str(fake_py)),
                patch.object(sys, "prefix", str(py_root)),
                patch("sysconfig.get_path", return_value=str(py_root / "Scripts")),
                patch("shutil.which", return_value=None),
                patch.dict(sys.modules, {"deno": None}),
            ):
                cap2 = self._execute_spec_with_stubs()
                self.assertIn((str(bin_deno.resolve()), "bin"), cap2["binaries"])

            # Case 3: shutil.which("deno") fallback (rejecting .cmd wrapper, accepting .exe)
            bin_deno.unlink()
            path_deno = root / "Scoop" / "apps" / "deno" / "deno.exe"
            path_deno.parent.mkdir(parents=True)
            path_deno.write_bytes(b"MZ_DENO_PATH")
            cmd_shim = root / "Scoop" / "shims" / "deno.cmd"
            cmd_shim.parent.mkdir(parents=True)
            cmd_shim.write_text("@echo off\r\n", encoding="utf-8")

            with (
                patch.object(sys, "executable", str(fake_py)),
                patch.object(sys, "prefix", str(py_root)),
                patch("sysconfig.get_path", return_value=str(py_root / "Scripts")),
                patch(
                    "shutil.which",
                    side_effect=lambda nm: str(path_deno) if nm == "deno.exe" else str(cmd_shim),
                ),
                patch.dict(sys.modules, {"deno": None}),
            ):
                cap3 = self._execute_spec_with_stubs()
                self.assertIn((str(path_deno.resolve()), "bin"), cap3["binaries"])
                self.assertNotIn((str(cmd_shim.resolve()), "bin"), cap3["binaries"])

            # Case 4: Execute the exact $DenoLookupCode Python snippet from scripts/build-windows.ps1
            ps1_text = (REPO_ROOT / "scripts" / "build-windows.ps1").read_text(encoding="utf-8")
            m = re.search(r"\$DenoLookupCode\s*=\s*@'\n(.*?)\n'@", ps1_text, re.DOTALL)
            self.assertIsNotNone(m, "Expected $DenoLookupCode heredoc in scripts/build-windows.ps1")
            assert m is not None
            scripts_deno.write_bytes(b"MZ_DENO_PS1")
            proc = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    f"import sys; sys.executable = {str(fake_py)!r}; sys.prefix = {str(py_root)!r}\n" + m.group(1),
                ],
                capture_output=True,
                text=True,
                timeout=5.0,
                check=True,
            )
            self.assertEqual(Path(proc.stdout.strip()), scripts_deno.resolve())

            # Case 5: platform_utils.detect_js_runtimes resolves bundled _internal/bin/deno.exe & deno wheel
            bundle_internal = root / "dist" / "AetherDL" / "_internal"
            (bundle_internal / "bin").mkdir(parents=True)
            bundled_deno = bundle_internal / "bin" / "deno.exe"
            bundled_deno.write_bytes(b"MZ_BUNDLED_DENO")
            with (
                patch.object(sys, "platform", "win32"),
                patch.object(sys, "_MEIPASS", str(bundle_internal), create=True),
                patch("shutil.which", return_value=None),
            ):
                rt = pu_mod.detect_js_runtimes()
                self.assertEqual(rt.get("deno", {}).get("path"), str(bundled_deno))

        pu_mod.detect_js_runtimes(force_refresh=True)

    def test_cookies_windows_exclusive_lock_winerror32_fallback_and_non_crashing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            local = Path(tmp) / "LocalAppData"
            roaming = Path(tmp) / "RoamingAppData"
            chrome_cookies = local / "Google" / "Chrome" / "User Data" / "Default" / "Network" / "Cookies"
            chrome_cookies.parent.mkdir(parents=True)
            chrome_cookies.write_bytes(b"SQLite format 3\x00")

            win32_lock_err = PermissionError(
                13,
                "The process cannot access the file because it is being used by another process",
                str(chrome_cookies),
            )
            win32_lock_err.winerror = 32  # type: ignore[attr-defined]

            with ck_mod._lock:
                ck_mod._cache.clear()
                ck_mod._profile_cache.clear()

            with (
                patch.object(sys, "platform", "win32"),
                patch.dict(os.environ, {"LOCALAPPDATA": str(local), "APPDATA": str(roaming)}, clear=False),
                patch.object(ck_mod, "extract_cookies_from_browser", side_effect=win32_lock_err),
            ):
                # 1. No prior cache + exclusive WinError 32 lock -> graceful CookieResult(ok=False), zero crash
                res = ck_mod.prepare("chrome", force=True)
                self.assertFalse(res.ok)
                self.assertIn("Close the browser completely", res.message)
                self.assertEqual(ck_mod.ydl_cookie_opts("chrome"), {})
                self.assertIsNone(ck_mod.load_cookie_jar("chrome"))

                # 2. In-app capture cookies still work seamlessly when browser DB is locked
                ck_mod.save_capture_cookies(
                    [
                        {
                            "domain": ".youtube.com",
                            "path": "/",
                            "name": "SID",
                            "value": "cap_token_123",
                            "secure": True,
                            "http_only": True,
                            "expires": int(time.time()) + 3600,
                        }
                    ]
                )
                opts_with_cap = ck_mod.ydl_cookie_opts("chrome")
                self.assertIn("cookiefile", opts_with_cap)
                self.assertIn("cap_token_123", Path(opts_with_cap["cookiefile"]).read_text(encoding="utf-8"))
                jar_with_cap = ck_mod.load_cookie_jar("chrome")
                self.assertIsNotNone(jar_with_cap)
                assert jar_with_cap is not None
                self.assertTrue(any(c.name == "SID" and c.value == "cap_token_123" for c in jar_with_cap))
                ck_mod.clear_capture_cookies()

                # 3. Prior valid extracted cookies-chrome.txt snapshot on disk serves stale-while-locked for downloads
                with ck_mod._lock:
                    ck_mod._cache.clear()
                snap_file = ck_mod._cache_dir() / "cookies-chrome.txt"
                snap_file.write_text(
                    "# Netscape HTTP Cookie File\n"
                    ".example.com\tTRUE\t/\tTRUE\t2147483647\tsession_id\talive_from_snapshot\n",
                    encoding="utf-8",
                )
                dl_res = ck_mod.prepare("chrome", force=False)
                self.assertTrue(dl_res.ok)
                self.assertEqual(dl_res.count, 1)
                self.assertEqual(dl_res.path, str(snap_file))

                # Explicit "Test Cookies" (force=True) still reports the live lock status accurately
                test_btn_res = ck_mod.prepare("chrome", force=True)
                self.assertFalse(test_btn_res.ok)
                self.assertIn("Close the browser completely", test_btn_res.message)

                # 4. Locked custom cookies.txt file & transient os.replace sharing violation retry
                locked_txt = Path(tmp) / "locked_cookies.txt"
                locked_txt.write_text(
                    "# Netscape HTTP Cookie File\n.example.org\tTRUE\t/\tFALSE\t0\tk\tv\n",
                    encoding="utf-8",
                )
                with patch.object(Path, "read_text", side_effect=win32_lock_err):
                    file_locked_res = ck_mod.prepare("file", str(locked_txt), force=True)
                    self.assertFalse(file_locked_res.ok)

                real_replace = os.replace
                attempts = {"n": 0}

                def _flaky_replace(src: Any, dst: Any) -> None:
                    attempts["n"] += 1
                    if attempts["n"] < 3:
                        raise win32_lock_err
                    real_replace(src, dst)

                target_priv = Path(tmp) / "atomic_retry.txt"
                with patch("os.replace", side_effect=_flaky_replace):
                    ck_mod._atomic_write_private(target_priv, "secret_cookie_line\n")
                self.assertEqual(attempts["n"], 3)
                self.assertEqual(target_priv.read_text(encoding="utf-8"), "secret_cookie_line\n")

            with ck_mod._lock:
                ck_mod._cache.clear()
                ck_mod._profile_cache.clear()

    def test_installer_iss_utf16_powershell_link_files_binary_guard_and_run_bat(self) -> None:
        iss_text = (REPO_ROOT / "scripts" / "installer.iss").read_text(encoding="utf-8")
        self.assertIn("CloseApplications=yes", iss_text)
        self.assertIn("CloseApplicationsFilter=*.exe", iss_text)
        self.assertIn(f'"{ww_mod.AETHER_WIN32_MUTEX_NAME}"', iss_text)
        self.assertIn("AppMutex={#MyAppMutex}", iss_text)
        self.assertIn("[InstallDelete]", iss_text)
        self.assertIn('Name: "{app}\\_internal"', iss_text)
        self.assertIn(
            'Subkey: "Software\\Classes\\magnet\\shell\\open\\command"; ValueType: string; ValueName: ""; ValueData: """{app}\\{#MyAppExeName}"" ""%1"""',
            iss_text,
        )
        self.assertIn(
            'Subkey: "Software\\Classes\\AetherDL.Torrent\\shell\\open\\command"; ValueType: string; ValueName: ""; ValueData: """{app}\\{#MyAppExeName}"" ""%1"""',
            iss_text,
        )
        self.assertIn("uninsdeletevalue uninsdeletekeyifempty", iss_text)
        self.assertIn('Type: dirifempty; Name: "{app}"', iss_text)
        self.assertNotIn("aether.db", iss_text.split("[UninstallDelete]", 1)[1].split("[Code]", 1)[0].splitlines()[1] if False else "")
        uninstall_section = iss_text.split("[UninstallDelete]", 1)[1].split("[Code]", 1)[0]
        for line in uninstall_section.splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith(";"):
                self.assertNotIn("aether.db", stripped)

        # run.bat avoids parse-time %ERRORLEVEL% inside parenthesized blocks & avoids EnableDelayedExpansion
        run_bat = (REPO_ROOT / "run.bat").read_text(encoding="utf-8")
        self.assertNotIn("EnableDelayedExpansion", run_bat)
        for paren_block in re.findall(r"\([^)]*\)", run_bat, flags=re.DOTALL):
            self.assertNotIn("%ERRORLEVEL%", paren_block)

        # main.py respects `--` option terminator
        with patch.object(sys, "platform", "win32"), patch.object(ww_mod, "run_windows_app", return_value=0) as rwa:
            self.assertEqual(main_mod.main(["AetherDL.exe", "--", "-V"]), 0)
            rwa.assert_called_once()

        # Windows PowerShell 5.1 UTF-16LE BOM .txt link list & binary file rejection
        with tempfile.TemporaryDirectory() as tmp:
            utf16_links = Path(tmp) / "ps_links.txt"
            utf16_links.write_bytes("https://cdn.example.com/win64.zip\r\n".encode("utf-16"))
            decoded_txt, fname = ww_mod.encode_picked_file_for_bridge(utf16_links)
            self.assertEqual(fname, "ps_links.txt")
            self.assertIn("https://cdn.example.com/win64.zip", decoded_txt)

            bad_exe = Path(tmp) / "installer.exe"
            bad_exe.write_bytes(b"MZ\x90\x00\x03\x00\x00\x00http://ocsp.digicert.com/cert")
            with self.assertRaises(ValueError):
                ww_mod.encode_picked_file_for_bridge(bad_exe)

            grabbed_texts: list[str] = []
            stub_win = SimpleNamespace(
                bridge=SimpleNamespace(
                    grab_torrent_bytes=MagicMock(return_value=1),
                    grab_links_from_text=lambda txt, source="cli": grabbed_texts.append(txt),
                    emit_event=MagicMock(),
                ),
                _view_lock=None,
            )
            ww_mod.process_cli_arguments(stub_win, [str(utf16_links), str(bad_exe)])
            combined = "\n".join(grabbed_texts)
            self.assertIn("https://cdn.example.com/win64.zip", combined)
            self.assertNotIn("ocsp.digicert.com", combined)

    def test_cli_rejected_file_no_b64_leak_and_unc_file_uri_resolution(self) -> None:
        from aether_dl import app_window as aw_mod
        from aether_dl.link_analyzer import extract_urls

        with tempfile.TemporaryDirectory() as tmp:
            # Base64 of "https://example.com/unwanted" embedded in rejected local filenames
            b64_stem = "aHR0cHM6Ly9leGFtcGxlLmNvbS91bndhbnRlZA=="
            rejected_iso = Path(tmp) / f"{b64_stem}.iso"
            rejected_iso.write_bytes(b"ISO9660_BINARY_IMAGE")
            rejected_nul = Path(tmp) / f"{b64_stem}.txt"
            rejected_nul.write_bytes(b"binary\x00payload\x00not_links")
            oversized_torrent = Path(tmp) / f"{b64_stem}.torrent"
            oversized_torrent.write_bytes(b"d8:announce15:http://t.local/e")

            real_stat = Path.stat

            def _mock_stat(self_p: Path, *a: Any, **kw: Any) -> Any:
                st = real_stat(self_p, *a, **kw)
                if self_p.name == oversized_torrent.name:
                    return SimpleNamespace(st_size=33 * 1024 * 1024, st_mode=st.st_mode)
                return st

            grabbed_win: list[str] = []
            grabbed_torrents: list[str] = []
            stub_win = SimpleNamespace(
                bridge=SimpleNamespace(
                    grab_torrent_bytes=lambda _b, src: (grabbed_torrents.append(src), 1)[1],
                    grab_links_from_text=lambda txt, source="cli": grabbed_win.append(txt),
                    emit_event=MagicMock(),
                ),
                _view_lock=None,
            )

            # 1. win_window.process_cli_arguments rejects local binary/oversized/Win-path args without leaking raw_arg
            with patch.object(Path, "stat", _mock_stat):
                ww_mod.process_cli_arguments(
                    stub_win,
                    [
                        str(rejected_iso),
                        str(rejected_nul),
                        str(oversized_torrent),
                        rf"C:\Downloads\{b64_stem}.iso",
                        f"file://nas01/public/{b64_stem}.iso",
                    ],
                )
            self.assertEqual(grabbed_torrents, [])
            self.assertEqual(grabbed_win, [])
            self.assertEqual(extract_urls("\n".join(grabbed_win)), [])

            # Extended URL schemes pass straight through
            ww_mod.process_cli_arguments(
                stub_win,
                [
                    "hxxps://mirror.example.org/pkg.tar.zst",
                    "mega://enc2?test",
                    "ed2k://|file|Ubuntu.iso|1024|0123456789ABCDEF0123456789ABCDEF|/",
                ],
            )
            joined_schemes = "\n".join(grabbed_win)
            self.assertIn("hxxps://mirror.example.org/pkg.tar.zst", joined_schemes)
            self.assertIn("mega://enc2?test", joined_schemes)
            self.assertIn("ed2k://|file|Ubuntu.iso|", joined_schemes)

            # 2. UNC & localhost file:// URI resolution preserves UNC server name (`\\nas01\public\...`)
            with patch.object(sys, "platform", "win32"):
                unc_p = ww_mod._resolve_file_uri_to_path("file://nas01/public/My%20Torrent.torrent")
                self.assertEqual(str(unc_p), r"\\nas01\public\My Torrent.torrent")
                loc_p = ww_mod._resolve_file_uri_to_path("file://localhost/C:/Users/Alice/My%20Torrent.torrent")
                self.assertEqual(str(loc_p), r"C:\Users\Alice\My Torrent.torrent")
                drv_p = ww_mod._resolve_file_uri_to_path("file:///C:/Users/Alice/My%20Torrent.torrent")
                self.assertEqual(str(drv_p), r"C:\Users\Alice\My Torrent.torrent")

                real_is_file = Path.is_file
                real_read_bytes = Path.read_bytes
                target_unc = r"\\nas01\public\My Torrent.torrent"

                def _unc_is_file(self_p: Path) -> bool:
                    if str(self_p) == target_unc:
                        return True
                    return real_is_file(self_p)

                def _unc_stat(self_p: Path, *a: Any, **kw: Any) -> Any:
                    if str(self_p) == target_unc:
                        return SimpleNamespace(st_size=64)
                    return real_stat(self_p, *a, **kw)

                def _unc_read_bytes(self_p: Path) -> bytes:
                    if str(self_p) == target_unc:
                        return b"d8:announce15:http://t.local/e"
                    return real_read_bytes(self_p)

                with (
                    patch.object(Path, "is_file", _unc_is_file),
                    patch.object(Path, "stat", _unc_stat),
                    patch.object(Path, "read_bytes", _unc_read_bytes),
                ):
                    ww_mod.process_cli_arguments(stub_win, ["file://nas01/public/My%20Torrent.torrent"])
                self.assertEqual(grabbed_torrents, [target_unc])

            # 3. app_window.AetherApplication.do_command_line also drops rejected local files & forwards new schemes
            grabbed_linux: list[str] = []
            done_ev = [False]

            def _linux_grab(txt: str, source: str = "cli") -> None:
                _ = source
                grabbed_linux.append(txt)
                done_ev[0] = True

            fake_linux_win = SimpleNamespace(
                bridge=SimpleNamespace(
                    grab_torrent_bytes=MagicMock(return_value=1),
                    grab_links_from_text=_linux_grab,
                    emit_event=MagicMock(),
                ),
                _view_lock=None,
            )
            fake_app = SimpleNamespace(
                activate=lambda: None,
                _window=fake_linux_win,
            )
            arg_list = [
                "aether-dl",
                str(rejected_iso),
                str(rejected_nul),
                "ed2k://|file|Test.bin|512|ABCDEF0123456789ABCDEF0123456789|/",
            ]

            def _create_gfile(arg: str) -> Any:
                return SimpleNamespace(is_native=lambda: True, get_path=lambda: arg)

            fake_cmdline = SimpleNamespace(
                get_arguments=lambda: arg_list,
                create_file_for_arg=_create_gfile,
            )
            aw_mod.AetherApplication.do_command_line(fake_app, fake_cmdline)  # type: ignore[arg-type]
            for _ in range(50):
                if done_ev[0]:
                    break
                time.sleep(0.02)
            self.assertTrue(done_ev[0])
            linux_joined = "\n".join(grabbed_linux)
            self.assertNotIn(b64_stem, linux_joined)
            self.assertEqual([u for u in extract_urls(linux_joined) if "unwanted" in u], [])
            self.assertIn("ed2k://|file|Test.bin|", linux_joined)


if __name__ == "__main__":
    unittest.main()
