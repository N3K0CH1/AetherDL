# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""v1.7.0 Cross-Platform (Windows + Linux) Engine Safety & High-Throughput Transfer Tests.

Covers:
1. `_pwrite_all` & `_pread_bytes` short-write retry, simulated Windows `nt` OVERLAPPED `WriteFile`
   (including >4 GiB 64-bit offsets and `ERROR_DISK_FULL`), and lock-serialized `lseek+write` fallback.
2. `_O_BINARY` preservation of `0x1A` (Ctrl+Z) & LF bytes and `_fast_preallocate` Windows fallback.
3. `_safe_replace` and `_safe_unlink` Windows Defender / `WinError 32` transient `PermissionError` retry.
4. Cross-platform `sanitize_filename` Win32 illegal chars, trailing dots/spaces, and reserved device stems.
5. Windows process creation (`CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP`), `taskkill /F /T /PID` tree
   teardown, `cmd.exe /d /s /c` reconnect execution, `.exe` BitTorrent discovery, and POSIX-free imports.
6. Dynamic End-Game Straggler Tail Bisection (`>= 4 MiB`), speedup proof, and mid-bisection pause/resume
   with 100% byte-exact SHA-256 verification.
7. `chunks_per_download = 32` high-BDP end-to-end transfer and `TCP_NODELAY` socket configuration.
"""

from __future__ import annotations

import ctypes
import errno
import hashlib
import http.server
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import httpx

import aether_dl.downloader as dl_mod
import aether_dl.mega_engine as mega_mod
import aether_dl.torrent_engine as te_mod
from aether_dl.downloader import (
    DYNAMIC_SPLIT_MIN_BYTES,
    MAX_CHUNKS_PER_DOWNLOAD,
    DownloadManager,
    _InsufficientDiskSpaceError,
    _fast_preallocate,
    _pread_bytes,
    _pwrite_all,
    _safe_replace,
    _safe_unlink,
    _try_bisect_straggler,
)
from aether_dl.models import AppSettings, DownloadItem
from aether_dl.net_utils import (
    apply_stream_tcp_nodelay,
    filename_from_url,
    is_direct_extension,
    make_http_client,
    sanitize_filename,
)
from tests.helpers import local_http_server, managed_download_manager, wait_for_status


class V170CrossPlatformAndSpeedTests(unittest.TestCase):
    # ------------------------------------------------------------------
    # 1. _pwrite_all / _pread_bytes / _O_BINARY / _fast_preallocate
    # ------------------------------------------------------------------

    def test_pwrite_all_short_writes_and_zero_return_guard(self) -> None:
        """POSIX _pwrite_all loops cleanly on short writes in both downloader & mega_engine."""
        payload = os.urandom(100)
        # Both downloader and mega_engine must share the exact same _WinOverlapped class so
        # process-global ctypes.windll.kernel32.WriteFile.argtypes never sees a duplicate pointer type
        self.assertIs(dl_mod._WinOverlapped, mega_mod._WinOverlapped)

        for mod in (dl_mod, mega_mod):
            calls: list[tuple[int, bytes, int]] = []
            step_sizes = [1, 7, 13, 29, 50]

            def fake_pwrite(fd: int, view: Any, off: int) -> int:
                raw = bytes(view)
                take = min(len(raw), step_sizes[min(len(calls), len(step_sizes) - 1)])
                calls.append((fd, raw[:take], off))
                return take

            with patch.object(mod.os, "name", "posix"), patch.object(mod.os, "pwrite", fake_pwrite, create=True):
                written = mod._pwrite_all(42, memoryview(payload), 1000)
            self.assertEqual(written, len(payload))
            reconstructed = bytearray(len(payload))
            for fd_arg, chunk_b, off_arg in calls:
                self.assertEqual(fd_arg, 42)
                rel = off_arg - 1000
                reconstructed[rel : rel + len(chunk_b)] = chunk_b
            self.assertEqual(bytes(reconstructed), payload)
            self.assertGreaterEqual(len(calls), 5)

            # 0-byte return from pwrite raises OSError instead of spinning forever
            with patch.object(mod.os, "name", "posix"), patch.object(mod.os, "pwrite", lambda *_a: 0, create=True):
                with self.assertRaises(OSError):
                    mod._pwrite_all(42, b"abc", 0)

            # Empty write is an immediate no-op returning 0
            self.assertEqual(mod._pwrite_all(42, b"", 999), 0)

    def test_pwrite_all_simulated_windows_overlapped_64bit_and_disk_full(self) -> None:
        """Simulated Windows `nt` uses msvcrt.get_osfhandle + kernel32.WriteFile OVERLAPPED (64-bit offsets!)."""
        payload = b"Win32-OVERLAPPED- lock-free random write!\x1a\r\n\x00END"
        high_offset = (5 << 32) | 0x89ABCDEF  # > 20 GiB offset exercising Offset & OffsetHigh!
        fake_handle = 0x000001F0C0FFEE00

        # Both downloader and mega_engine must share the exact same _WinOverlapped class so
        # process-global ctypes.windll.kernel32.WriteFile.argtypes never sees a duplicate pointer type
        self.assertIs(dl_mod._WinOverlapped, mega_mod._WinOverlapped)

        for mod in (dl_mod, mega_mod):
            recorded_writes: list[tuple[int, int, bytes]] = []

            fake_msvcrt = types.ModuleType("msvcrt")
            fake_msvcrt.get_osfhandle = lambda fd: fake_handle if fd == 77 else -1  # type: ignore[attr-defined]

            def fake_write_file(
                handle: int,
                buf: bytes,
                length: int,
                written_ptr: Any,
                ov_ptr: Any,
            ) -> int:
                ov = ov_ptr.contents
                full_off = (int(ov.OffsetHigh) << 32) | int(ov.Offset)
                # Simulate a short kernel write of at most 17 bytes per call
                take = min(int(length), 17)
                recorded_writes.append((handle, full_off, bytes(buf[:take])))
                written_ptr.contents.value = take
                return 1

            fake_kernel32 = MagicMock()
            fake_kernel32.WriteFile.side_effect = fake_write_file
            fake_kernel32.GetLastError.return_value = 0
            fake_windll = MagicMock()
            fake_windll.kernel32 = fake_kernel32

            with (
                patch.dict(sys.modules, {"msvcrt": fake_msvcrt}),
                patch.object(mod.os, "name", "nt"),
                patch.object(mod.ctypes, "windll", fake_windll, create=True),
            ):
                n_total = mod._pwrite_all(77, payload, high_offset)

            self.assertEqual(n_total, len(payload))
            self.assertGreaterEqual(len(recorded_writes), 3)
            out_buf = bytearray(len(payload))
            for h_seen, off_seen, data_seen in recorded_writes:
                self.assertEqual(h_seen, fake_handle)
                rel = off_seen - high_offset
                out_buf[rel : rel + len(data_seen)] = data_seen
            self.assertEqual(bytes(out_buf), payload)

            # Verify ERROR_DISK_FULL (WinError 112) maps cleanly to errno.ENOSPC
            fake_kernel32.WriteFile.side_effect = lambda *_a: 0
            fake_kernel32.GetLastError.return_value = 112
            with (
                patch.dict(sys.modules, {"msvcrt": fake_msvcrt}),
                patch.object(mod.os, "name", "nt"),
                patch.object(mod.ctypes, "windll", fake_windll, create=True),
                patch.object(mod.ctypes, "get_last_error", return_value=0, create=True),
            ):
                with self.assertRaises(OSError) as ctx_full:
                    mod._pwrite_all(77, b"data", 0)
                self.assertEqual(ctx_full.exception.errno, errno.ENOSPC)

    def test_pwrite_all_and_pread_bytes_windows_fallback_parallel_safety(self) -> None:
        """When msvcrt/get_osfhandle is mocked/unavailable on `nt`, fallback_lock + lseek + write is 100% thread-safe."""
        num_threads = 8
        slice_len = 8192 + 37
        expected = os.urandom(num_threads * slice_len)
        # Include 0x1A (DOS EOF) and \n bytes deliberately to verify binary-clean writes
        expected = b"\x1a\n\r\n\x00" + expected[5:]

        fake_msvcrt = types.ModuleType("msvcrt")

        def _bad_osf(_fd: int) -> int:
            raise OSError("not a real Win32 handle in mocked test")

        fake_msvcrt.get_osfhandle = _bad_osf  # type: ignore[attr-defined]

        with tempfile.TemporaryDirectory() as tmp:
            fpath = Path(tmp) / "parallel_fallback.bin"
            fd = os.open(str(fpath), os.O_CREAT | os.O_RDWR | os.O_TRUNC | dl_mod._O_BINARY, 0o644)
            fb_lock = threading.Lock()
            try:
                with (
                    patch.dict(sys.modules, {"msvcrt": fake_msvcrt}),
                    patch.object(dl_mod.os, "name", "nt"),
                    patch.object(dl_mod, "_LINUX_FALLOCATE", None),
                ):
                    _fast_preallocate(fd, len(expected))
                    self.assertEqual(os.fstat(fd).st_size, len(expected))

                    barrier = threading.Barrier(num_threads)
                    errs: list[Exception] = []

                    def writer(idx: int) -> None:
                        try:
                            barrier.wait(timeout=5.0)
                            off = idx * slice_len
                            chunk = expected[off : off + slice_len]
                            # Write in two sub-slices out of order to stress lseek+write serialization
                            mid = len(chunk) // 2
                            _pwrite_all(fd, chunk[mid:], off + mid, fallback_lock=fb_lock)
                            _pwrite_all(fd, chunk[:mid], off, fallback_lock=fb_lock)
                        except Exception as exc:
                            errs.append(exc)

                    threads = [threading.Thread(target=writer, args=(i,)) for i in range(num_threads)]
                    for t in threads:
                        t.start()
                    for t in threads:
                        t.join(timeout=5.0)
                    self.assertEqual(errs, [])

                    # Also verify _pread_bytes fallback reads exact slices under `nt`
                    sample_mid = _pread_bytes(fd, 512, slice_len + 19, fallback_lock=fb_lock)
                    self.assertEqual(sample_mid, expected[slice_len + 19 : slice_len + 19 + 512])
            finally:
                os.close(fd)

            self.assertEqual(fpath.read_bytes(), expected)

            # Verify _fast_preallocate maps Windows ERROR_DISK_FULL (winerror=112) to _InsufficientDiskSpaceError
            win_enospc = OSError("Disk full")
            win_enospc.winerror = 112  # type: ignore[attr-defined]
            fd2 = os.open(str(fpath), os.O_RDWR | dl_mod._O_BINARY)
            try:
                with (
                    patch.object(dl_mod, "_LINUX_FALLOCATE", None),
                    patch.object(dl_mod.os, "ftruncate", side_effect=win_enospc),
                ):
                    with self.assertRaises(_InsufficientDiskSpaceError):
                        _fast_preallocate(fd2, len(expected) + 4096)
            finally:
                os.close(fd2)

    def test_o_binary_flag_passed_to_os_open(self) -> None:
        """Every os.open in downloader.py and mega_engine.py must include _O_BINARY when non-zero."""
        seen_flags: list[int] = []
        orig_open = os.open

        def spy_open(path: Any, flags: int, mode: int = 0o777, *args: Any, **kwargs: Any) -> int:
            if str(path).endswith(".aetherpart"):
                seen_flags.append(flags)
            # Strip synthetic 0x8000 before calling Linux os.open so kernel flags stay valid
            return orig_open(path, flags & ~0x8000, mode, *args, **kwargs)

        payload = b"binary\x1a\ncontent" * 80_000  # > 1 MiB

        class _RangeHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                rng = self.headers.get("Range") or ""
                m = re.match(r"bytes=(\d+)-(\d*)", rng)
                if m:
                    s = int(m.group(1))
                    e = int(m.group(2)) if m.group(2) else len(payload) - 1
                    body = payload[s : e + 1]
                    self.send_response(206)
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Content-Range", f"bytes {s}-{e}/{len(payload)}")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(200)
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        with local_http_server(_RangeHandler) as (_srv, _port, base_url):
            with (
                patch.object(dl_mod, "_O_BINARY", 0x8000),
                patch.object(dl_mod.os, "open", side_effect=spy_open),
                managed_download_manager(settings_overrides={"chunks_per_download": 2}) as (tmp, _db, _cfg, mgr),
            ):
                it = DownloadItem(
                    url=f"{base_url}/ctrlz.bin",
                    filename="ctrlz.bin",
                    save_dir=str(tmp),
                    total_bytes=len(payload),
                    supports_range=True,
                )
                mgr.enqueue_items([it])
                fin = wait_for_status(mgr, it.id, ("completed", "failed"), timeout=10.0)
                self.assertEqual(fin["status"], "completed")
                self.assertEqual((tmp / "ctrlz.bin").read_bytes(), payload)

        self.assertTrue(seen_flags, "Expected os.open to be called for multi-chunk .aetherpart")
        self.assertTrue(all((fl & 0x8000) == 0x8000 for fl in seen_flags))

    # ------------------------------------------------------------------
    # 2. _safe_replace & _safe_unlink Windows Defender AV Resilience
    # ------------------------------------------------------------------

    def test_safe_replace_and_safe_unlink_retry_transient_permission_error(self) -> None:
        """_safe_replace and _safe_unlink retry transient WinError 32 / PermissionError with exact backoff."""
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "video.mp4.aetherpart"
            dst = Path(tmp) / "video.mp4"
            src.write_bytes(b"completed-stream")

            orig_replace = os.replace
            attempts = [0]
            sleeps: list[float] = []

            def flaky_replace(s: Any, d: Any) -> None:
                attempts[0] += 1
                if attempts[0] <= 3:
                    raise PermissionError(13, "WinError 32: file in use by Windows Defender")
                orig_replace(s, d)

            with (
                patch.object(dl_mod.os, "replace", side_effect=flaky_replace),
                patch.object(dl_mod.time, "sleep", side_effect=sleeps.append),
            ):
                _safe_replace(src, dst)

            self.assertEqual(attempts[0], 4)
            self.assertEqual(sleeps, [0.02, 0.04, 0.08])
            self.assertFalse(src.exists())
            self.assertEqual(dst.read_bytes(), b"completed-stream")

            # Exhausting all 5 retries raises PermissionError cleanly
            src2 = Path(tmp) / "locked.aetherpart"
            src2.write_bytes(b"x")
            sleeps_fail: list[float] = []
            with (
                patch.object(dl_mod.os, "replace", side_effect=PermissionError("WinError 32")),
                patch.object(dl_mod.time, "sleep", side_effect=sleeps_fail.append),
            ):
                with self.assertRaises(PermissionError):
                    _safe_replace(src2, Path(tmp) / "locked.bin")
            self.assertEqual(sleeps_fail, [0.02, 0.04, 0.08, 0.15, 0.25])

            # _safe_unlink retries transient PermissionError then deletes file
            unlink_tries = [0]
            unlink_sleeps: list[float] = []
            orig_unlink = Path.unlink

            def flaky_unlink(self_p: Path, missing_ok: bool = False) -> None:
                unlink_tries[0] += 1
                if unlink_tries[0] <= 2:
                    raise PermissionError("WinError 32")
                orig_unlink(self_p, missing_ok=missing_ok)

            with (
                patch.object(Path, "unlink", flaky_unlink),
                patch.object(dl_mod.time, "sleep", side_effect=unlink_sleeps.append),
            ):
                _safe_unlink(src2)
            self.assertEqual(unlink_tries[0], 3)
            self.assertEqual(unlink_sleeps, [0.02, 0.04])
            self.assertFalse(src2.exists())

    # ------------------------------------------------------------------
    # 3. Cross-Platform Win32 + Linux sanitize_filename
    # ------------------------------------------------------------------

    def test_sanitize_filename_win32_reserved_stems_and_illegal_chars(self) -> None:
        """sanitize_filename neutralizes Win32 reserved device names, illegal chars, control bytes & trailing dots."""
        for stem in (
            "CON", "con", "PRN", "Aux", "NUL", "nul",
            *(f"COM{i}" for i in range(1, 10)),
            *(f"lpt{i}" for i in range(1, 10)),
        ):
            self.assertEqual(sanitize_filename(stem, unquote_name=False), f"_{stem}")
            self.assertEqual(sanitize_filename(f"{stem}.zip", unquote_name=False), f"_{stem}.zip")
            self.assertEqual(sanitize_filename(f"{stem}.tar.gz", unquote_name=False), f"_{stem}.tar.gz")

        # Non-reserved lookalikes must NOT be prefixed
        self.assertEqual(sanitize_filename("COM10.zip", unquote_name=False), "COM10.zip")
        self.assertEqual(sanitize_filename("LPT0.iso", unquote_name=False), "LPT0.iso")
        self.assertEqual(sanitize_filename("CONSOLE.exe", unquote_name=False), "CONSOLE.exe")
        self.assertEqual(sanitize_filename("icon.png", unquote_name=False), "icon.png")

        # Illegal Win32 characters, control chars 0x00-0x1F, and trailing dots/spaces
        self.assertEqual(
            sanitize_filename('Movie: "Part 1" <1080p> | 60fps?.mkv . . ', unquote_name=False),
            "Movie_ _Part 1_ _1080p_ _ 60fps_.mkv",
        )
        self.assertEqual(
            sanitize_filename("bad\x00\x07\x1fname.tar.xz...", unquote_name=False),
            "badname.tar.xz",
        )
        self.assertEqual(sanitize_filename("...", fallback="fallback.bin", unquote_name=False), "fallback.bin")

        # URL path helpers use PurePosixPath (never WindowsPath) on unquoted ':' / '\\' URL segments
        self.assertEqual(
            filename_from_url("https://cdn.example.com/releases/C%3A%5Cevil%5Creal_archive.zip"),
            "real_archive.zip",
        )
        self.assertTrue(is_direct_extension("https://cdn.example.com/dl/v1%3A0/package.tar.gz"))
        self.assertTrue(is_direct_extension("https://cdn.example.com/dl/v1%3A0/installer.exe"))

    # ------------------------------------------------------------------
    # 4. Windows Process Tree Kill, cmd.exe Reconnect & POSIX-Free Import
    # ------------------------------------------------------------------

    def test_windows_process_spawning_taskkill_and_cmd_reconnect(self) -> None:
        """On Windows (`os.name == 'nt'`), child processes use CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP,
        `_kill_process_tree` invokes `taskkill /F /T /PID`, and reconnect uses `cmd.exe /d /s /c`."""
        expected_flags = dl_mod._WIN_CREATE_NO_WINDOW | dl_mod._WIN_CREATE_NEW_PROCESS_GROUP

        # 1. _kill_process_tree calls taskkill /F /T /PID <pid> with CREATE_NO_WINDOW
        fake_proc = MagicMock()
        fake_proc.pid = 42424
        fake_proc.poll.return_value = None
        fake_proc.stdout = None
        fake_proc.stderr = None
        fake_proc.stdin = None

        with (
            patch.object(dl_mod.os, "name", "nt"),
            patch.object(dl_mod.subprocess, "run") as mock_run,
        ):
            DownloadManager._kill_process_tree(fake_proc)

        mock_run.assert_called_once()
        tk_args, tk_kwargs = mock_run.call_args
        self.assertEqual(tk_args[0], ["taskkill", "/F", "/T", "/PID", "42424"])
        self.assertEqual(tk_kwargs.get("creationflags"), dl_mod._WIN_CREATE_NO_WINDOW)

        # 2. _run_extractor_cmd passes creationflags without start_new_session on Windows
        ext_proc = MagicMock()
        ext_proc.communicate.return_value = (b"", b"")
        ext_proc.returncode = 0
        with (
            patch.object(dl_mod.os, "name", "nt"),
            patch.object(dl_mod.subprocess, "Popen", return_value=ext_proc) as mock_ext_popen,
        ):
            dl_mod._run_extractor_cmd(["C:\\Program Files\\7-Zip\\7z.exe", "x", "arc.7z"])
        self.assertEqual(mock_ext_popen.call_args.kwargs.get("creationflags"), expected_flags)
        self.assertNotIn("start_new_session", mock_ext_popen.call_args.kwargs)

        # 3. Reconnect executes ["cmd.exe", "/d", "/s", "/c", cmd] with windowless creationflags on Windows
        rec_proc = MagicMock()
        rec_proc.communicate.return_value = (b"OK", b"")
        rec_proc.returncode = 0
        rec_proc.poll.return_value = 0
        rec_proc.stdout = None
        rec_proc.stderr = None
        rec_proc.stdin = None

        ip_seq = iter(["198.51.100.10", "203.0.113.55"])
        with managed_download_manager(
            settings_overrides={
                "reconnect_enabled": True,
                "reconnect_command": 'rasdial "MyVPN" /disconnect && rasdial "MyVPN"',
            }
        ) as (_tmp, _db, _cfg, mgr):
            with (
                patch.object(dl_mod.os, "name", "nt"),
                patch.object(dl_mod.subprocess, "Popen", return_value=rec_proc) as mock_rec_popen,
                patch.object(mgr, "_probe_direct_ip", side_effect=lambda **_kw: next(ip_seq)),
            ):
                res = mgr.test_reconnect()

        self.assertTrue(res["ok"], f"Expected Windows reconnect success, got: {res}")
        self.assertEqual(res["old_ip"], "198.51.100.10")
        self.assertEqual(res["new_ip"], "203.0.113.55")
        self.assertEqual(
            mock_rec_popen.call_args.args[0],
            'cmd.exe /d /s /c "rasdial "MyVPN" /disconnect && rasdial "MyVPN""',
        )
        self.assertEqual(mock_rec_popen.call_args.kwargs.get("creationflags"), expected_flags)

        # 4. torrent_engine on Windows disables rTorrent cleanly and discovers .exe daemons
        with tempfile.TemporaryDirectory() as tmp_bins:
            qb_exe = Path(tmp_bins) / "qBittorrent" / "qbittorrent.exe"
            qb_exe.parent.mkdir(parents=True)
            qb_exe.write_bytes(b"MZ")
            aria_exe = Path(tmp_bins) / "aria2" / "aria2c.exe"
            aria_exe.parent.mkdir(parents=True)
            aria_exe.write_bytes(b"MZ")
            with (
                patch.object(te_mod.os, "name", "nt"),
                patch.dict(te_mod.os.environ, {"ProgramFiles": tmp_bins, "LOCALAPPDATA": tmp_bins}, clear=False),
                patch.object(te_mod, "_platform_find_binary", return_value=None),
                patch.object(te_mod.shutil, "which", return_value=None),
                patch.object(te_mod, "_probe_binary_version", return_value="5.0.0"),
            ):
                self.assertFalse(te_mod.has_rtorrent())
                self.assertTrue(te_mod.has_qbittorrent())
                self.assertTrue(te_mod.has_aria2c())
                det = te_mod.detect_torrent_engines("rtorrent")
                by_id = {e["id"]: e for e in det["engines"]}
                self.assertFalse(by_id["rtorrent"]["available"])
                self.assertTrue(by_id["qbittorrent"]["available"])
                self.assertTrue(by_id["aria2c"]["available"])
                self.assertNotEqual(det["active_engine"], "rtorrent")

            # 5. QBittorrentRpcManager on Windows (`qbittorrent.exe`) writes BOTH qBittorrent.conf & qBittorrent.ini
            # with WebUI\Enabled=true + GUI minimize prefs, passes --no-splash, and uses stdin=subprocess.DEVNULL
            qb_mgr = te_mod.QBittorrentRpcManager()
            fake_qb_proc = MagicMock()
            fake_qb_proc.poll.return_value = None
            fake_qb_resp = MagicMock()
            fake_qb_resp.status_code = 200
            fake_qb_http = MagicMock()
            fake_qb_http.get.return_value = fake_qb_resp
            try:
                with (
                    patch.object(te_mod.os, "name", "nt"),
                    patch.dict(te_mod.os.environ, {"LOCALAPPDATA": tmp_bins}, clear=False),
                    patch.object(te_mod, "_find_qbittorrent_binary", return_value=str(qb_exe)),
                    patch.object(te_mod.subprocess, "Popen", return_value=fake_qb_proc) as mock_qb_popen,
                    patch.object(qb_mgr, "_rpc_client", return_value=MagicMock(__enter__=lambda _s: fake_qb_http, __exit__=lambda *_a: False)),
                ):
                    qb_mgr.ensure_running(enable_dht=False)
                qb_cmd_args = mock_qb_popen.call_args.args[0]
                self.assertIn("--no-splash", qb_cmd_args)
                self.assertNotIn("--confirm-legal-notice", qb_cmd_args)
                self.assertEqual(mock_qb_popen.call_args.kwargs.get("stdin"), subprocess.DEVNULL)
                self.assertEqual(mock_qb_popen.call_args.kwargs.get("creationflags"), expected_flags)
                qb_cfg_dir = Path(qb_mgr._tmp_dir) / "qBittorrent" / "config"
                conf_file = qb_cfg_dir / "qBittorrent.conf"
                ini_file = qb_cfg_dir / "qBittorrent.ini"
                self.assertTrue(conf_file.is_file(), "qBittorrent.conf must exist")
                self.assertTrue(ini_file.is_file(), "qBittorrent.ini must exist for Windows QSettings::IniFormat")
                ini_text = ini_file.read_text(encoding="utf-8")
                self.assertEqual(conf_file.read_text(encoding="utf-8"), ini_text)
                self.assertIn("[LegalNotice]\nAccepted=true", ini_text)
                self.assertIn("WebUI\\Enabled=true", ini_text)
                self.assertIn("General\\StartMinimized=true", ini_text)
                self.assertIn("General\\MinimizeToTray=true", ini_text)
            finally:
                qb_mgr._proc = None
                qb_mgr.shutdown()

            # Verify _probe_binary_version, Aria2RpcManager, and TransmissionRpcManager pass stdin=subprocess.DEVNULL
            te_mod._BINARY_VERSION_CACHE.clear()
            fake_ver_res = MagicMock(stdout="aria2 version 1.37.0\n", stderr="")
            with (
                patch.object(te_mod.os, "name", "nt"),
                patch.object(te_mod, "_find_binary", return_value=str(aria_exe)),
                patch.object(te_mod.subprocess, "run", return_value=fake_ver_res) as mock_ver_run,
            ):
                ver_str = te_mod._probe_binary_version(["aria2c", "--version"])
            self.assertEqual(ver_str, "1.37.0")
            self.assertEqual(mock_ver_run.call_args.kwargs.get("stdin"), subprocess.DEVNULL)
            self.assertEqual(mock_ver_run.call_args.kwargs.get("creationflags"), te_mod._WIN_CREATE_NO_WINDOW)

            aria_mgr = te_mod.Aria2RpcManager()
            fake_aria_proc = MagicMock()
            fake_aria_proc.poll.return_value = None
            try:
                with (
                    patch.object(te_mod, "_find_binary", return_value=str(aria_exe)),
                    patch.object(te_mod.subprocess, "Popen", return_value=fake_aria_proc) as mock_aria_popen,
                    patch.object(aria_mgr, "_call", return_value={"version": "1.37.0"}),
                ):
                    aria_mgr.ensure_running(enable_dht=False)
                self.assertEqual(mock_aria_popen.call_args.kwargs.get("stdin"), subprocess.DEVNULL)
            finally:
                aria_mgr._proc = None
                aria_mgr.shutdown()

            tr_mgr = te_mod.TransmissionRpcManager()
            fake_tr_proc = MagicMock()
            fake_tr_proc.poll.return_value = None
            try:
                with (
                    patch.object(te_mod, "_find_binary", return_value=str(Path(tmp_bins) / "transmission-daemon.exe")),
                    patch.object(te_mod.subprocess, "Popen", return_value=fake_tr_proc) as mock_tr_popen,
                    patch.object(tr_mgr, "_rpc_call", return_value={"version": "4.0.0"}),
                ):
                    tr_mgr.ensure_running(enable_dht=False)
                self.assertEqual(mock_tr_popen.call_args.kwargs.get("stdin"), subprocess.DEVNULL)
            finally:
                tr_mgr._proc = None
                tr_mgr.shutdown()

            # 6. extract_archive resolves bsdtar and unzip via find_binary() (covering _MEIPASS/WinGet/Scoop/Choco)
            with tempfile.TemporaryDirectory() as tmp_zip_dir:
                import zipfile

                zpath = Path(tmp_zip_dir) / "sample.zip"
                with zipfile.ZipFile(zpath, "w") as zf:
                    zf.writestr("hello.txt", "world")
                seen_find_bins: list[str] = []
                orig_fb = dl_mod.find_binary

                def _spy_fb(name: str) -> str | None:
                    seen_find_bins.append(name)
                    return orig_fb(name)

                with patch.object(dl_mod, "find_binary", side_effect=_spy_fb):
                    out_dir = dl_mod.extract_archive(zpath)
                self.assertIn("bsdtar", seen_find_bins)
                self.assertIn("unzip", seen_find_bins)
                self.assertEqual((out_dir / "hello.txt").read_text(encoding="utf-8"), "world")

    def test_import_engine_modules_with_posix_stdlib_masked_as_none(self) -> None:
        """Importing downloader, mega_engine, torrent_engine, net_utils, and models must succeed cleanly
        when POSIX-only modules (`pty`, `termios`, `fcntl`, `resource`, `pwd`, `grp`, `syslog`) are None."""
        repo_root = str(Path(__file__).resolve().parents[1])
        code = (
            "import sys\n"
            "for m in ('pty', 'termios', 'fcntl', 'resource', 'pwd', 'grp', 'syslog'):\n"
            "    sys.modules[m] = None\n"
            "import aether_dl.models as models\n"
            "import aether_dl.net_utils as net_utils\n"
            "import aether_dl.mega_engine as mega_engine\n"
            "import aether_dl.torrent_engine as torrent_engine\n"
            "import aether_dl.downloader as downloader\n"
            "assert torrent_engine.has_rtorrent() is False\n"
            "det = torrent_engine.detect_torrent_engines()\n"
            "rt = [e for e in det['engines'] if e['id'] == 'rtorrent'][0]\n"
            "assert rt['available'] is False\n"
            "print('POSIX_FREE_IMPORT_OK')\n"
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = repo_root + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        proc = subprocess.run(
            [sys.executable, "-W", "default", "-c", code],
            capture_output=True,
            text=True,
            env=env,
            timeout=15.0,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"Subprocess failed:\nSTDOUT:{proc.stdout}\nSTDERR:{proc.stderr}")
        self.assertIn("POSIX_FREE_IMPORT_OK", proc.stdout)

    # ------------------------------------------------------------------
    # 5. Dynamic End-Game Straggler Tail Bisection (Speed + Pause/Resume)
    # ------------------------------------------------------------------

    def test_end_game_tail_bisection_throttled_chunk0_speedup_and_pause_resume(self) -> None:
        """Idle workers dynamically bisect a throttled straggler chunk (`>= 4 MiB` remaining),
        finish significantly faster, and preserve 100% byte-exact SHA-256 across pause + resume!"""
        self.assertEqual(DYNAMIC_SPLIT_MIN_BYTES, 4 * 1024 * 1024)

        # Unit check on _try_bisect_straggler exact midpoint & 4 MiB minimum threshold
        below_thresh = [{"id": 0, "start": 0, "end": 4 * 1024 * 1024 - 2, "current": 0}]
        self.assertIsNone(_try_bisect_straggler(below_thresh))

        at_thresh = [{"id": 0, "start": 0, "end": 8 * 1024 * 1024 - 1, "current": 2 * 1024 * 1024}]
        split_id = _try_bisect_straggler(at_thresh)
        self.assertEqual(split_id, 1)
        expected_mid = (2 * 1024 * 1024) + ((8 * 1024 * 1024 - 2 * 1024 * 1024) // 2)
        self.assertEqual(at_thresh[0]["end"], expected_mid - 1)
        self.assertEqual(at_thresh[1]["start"], expected_mid)
        self.assertEqual(at_thresh[1]["current"], expected_mid)
        self.assertEqual(at_thresh[1]["end"], 8 * 1024 * 1024 - 1)

        # 24 MiB + 317B payload across 4 chunks -> Chunk 0 is ~6 MiB ([0 .. 6,291,534]).
        # Chunk 0 (start == 0) is throttled to ~2.5 MiB/s (64 KiB per 25ms -> ~2.4s alone if unbisected!).
        # Chunks 1..3 AND any bisected tail requests (0 < start < chunk0_orig_end) run at full loopback speed!
        total_len = (24 * 1024 * 1024) + 317
        payload = os.urandom(total_len)
        expected_sha256 = hashlib.sha256(payload).hexdigest()
        chunk0_initial_end = (total_len // 4) - 1

        req_lock = threading.Lock()
        range_requests: list[tuple[int, int]] = []
        bisect_seen_ev = threading.Event()
        throttle_chunk0 = [True]

        class _ThrottledChunk0Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def handle(self) -> None:
                try:
                    super().handle()
                except (ConnectionResetError, BrokenPipeError):
                    pass

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_HEAD(self) -> None:  # noqa: N802
                self.send_response(200)
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Length", str(total_len))
                self.send_header("ETag", '"v170-bisect-etag"')
                self.end_headers()

            def do_GET(self) -> None:  # noqa: N802
                rng = self.headers.get("Range") or ""
                m = re.match(r"bytes=(\d+)-(\d*)", rng)
                if not m:
                    self.send_response(200)
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Content-Length", str(total_len))
                    self.send_header("ETag", '"v170-bisect-etag"')
                    self.end_headers()
                    step0 = 65536
                    for off0 in range(0, len(payload), step0):
                        try:
                            self.wfile.write(payload[off0 : off0 + step0])
                            self.wfile.flush()
                        except OSError:
                            return
                        if throttle_chunk0[0]:
                            time.sleep(0.025)
                    return

                s = int(m.group(1))
                e = min(total_len - 1, int(m.group(2)) if m.group(2) else total_len - 1)
                with req_lock:
                    range_requests.append((s, e))
                    if 0 < s <= chunk0_initial_end:
                        bisect_seen_ev.set()

                body = payload[s : e + 1]
                self.send_response(206)
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Range", f"bytes {s}-{e}/{total_len}")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("ETag", '"v170-bisect-etag"')
                self.end_headers()

                is_slow_origin = (s == 0) and throttle_chunk0[0]
                step = 65536
                for off in range(0, len(body), step):
                    try:
                        self.wfile.write(body[off : off + step])
                        self.wfile.flush()
                    except OSError:
                        return
                    if is_slow_origin:
                        time.sleep(0.025)

        with local_http_server(_ThrottledChunk0Handler) as (_srv, _port, base_url):
            # Part A: Uninterrupted end-game tail bisection proves speedup + exact SHA-256
            with managed_download_manager(settings_overrides={"chunks_per_download": 4}) as (tmp1, _db1, _cfg1, mgr1):
                t0 = time.monotonic()
                item1 = DownloadItem(
                    url=f"{base_url}/straggler.bin",
                    filename="straggler.bin",
                    save_dir=str(tmp1),
                    total_bytes=total_len,
                    supports_range=True,
                )
                mgr1.enqueue_items([item1])
                fin1 = wait_for_status(mgr1, item1.id, ("completed", "failed"), timeout=15.0)
                elapsed = time.monotonic() - t0

                self.assertEqual(fin1["status"], "completed", f"Failed: {fin1.get('error')}")
                self.assertTrue(bisect_seen_ev.is_set(), f"Expected Chunk 0 tail bisection; ranges={range_requests}")
                # Unbisected 6 MiB Chunk 0 at 64 KiB / 25ms would take >= 2.40s; bisection cuts it well below 1.9s!
                self.assertLess(elapsed, 2.1, f"Expected tail bisection speedup (<2.1s vs 2.4s+), took {elapsed:.2f}s")
                out1 = tmp1 / "straggler.bin"
                self.assertEqual(out1.stat().st_size, total_len)
                self.assertEqual(hashlib.sha256(out1.read_bytes()).hexdigest(), expected_sha256)

            # Part B: Mid-bisection pause + SQLite chunk-map invariant check + resume -> exact SHA-256!
            range_requests.clear()
            bisect_seen_ev.clear()
            with managed_download_manager(settings_overrides={"chunks_per_download": 4}) as (tmp2, db2, _cfg2, mgr2):
                item2 = DownloadItem(
                    url=f"{base_url}/pause_bisect.bin",
                    filename="pause_bisect.bin",
                    save_dir=str(tmp2),
                    total_bytes=total_len,
                    supports_range=True,
                )
                mgr2.enqueue_items([item2])
                self.assertTrue(bisect_seen_ev.wait(timeout=5.0), "Timed out waiting for Chunk 0 bisection")
                mgr2.pause(item2.id)
                paused_snap = wait_for_status(mgr2, item2.id, ("paused", "completed"), timeout=5.0)

                if paused_snap["status"] == "paused":
                    # Wait briefly for worker thread to unwind and persist final paused chunks
                    deadline_u = time.monotonic() + 3.0
                    while time.monotonic() < deadline_u and item2.id in mgr2._active_threads:
                        t_w = mgr2._active_threads.get(item2.id)
                        if t_w is None or not t_w.is_alive():
                            break
                        time.sleep(0.03)

                    persisted = next(d for d in db2.get_all_downloads() if d.id == item2.id)
                    self.assertGreaterEqual(len(persisted.chunks), 5, "Persisted chunks must include bisected slice")
                    self.assertTrue(
                        DownloadManager._chunks_valid_for_file(persisted.chunks, total_len, total_len),
                        f"Persisted bisected chunks have gap or overlap: {persisted.chunks}",
                    )

                    # Lift artificial throttle on resume and verify seamless byte-exact completion
                    throttle_chunk0[0] = False
                    mgr2.resume(item2.id)

                fin2 = wait_for_status(mgr2, item2.id, ("completed", "failed"), timeout=15.0)
                self.assertEqual(fin2["status"], "completed", f"Resume failed: {fin2.get('error')}")
                out2 = tmp2 / "pause_bisect.bin"
                self.assertEqual(out2.stat().st_size, total_len)
                self.assertEqual(hashlib.sha256(out2.read_bytes()).hexdigest(), expected_sha256)

            # Part C: Stream-First dynamic HTTP (supports_range=False initially) upgrades & bisects straggler Conn 0!
            throttle_chunk0[0] = True
            range_requests.clear()
            bisect_seen_ev.clear()
            with managed_download_manager(settings_overrides={"chunks_per_download": 4}) as (tmp3, _db3, _cfg3, mgr3):
                item3 = DownloadItem(
                    url=f"{base_url}/stream_first_bisect.bin",
                    filename="stream_first_bisect.bin",
                    save_dir=str(tmp3),
                    total_bytes=0,
                    supports_range=False,
                )
                mgr3.enqueue_items([item3])
                fin3 = wait_for_status(mgr3, item3.id, ("completed", "failed"), timeout=15.0)
                self.assertEqual(fin3["status"], "completed", f"Stream-first failed: {fin3.get('error')}")
                self.assertTrue(bisect_seen_ev.is_set(), f"Expected Stream-First tail bisection; ranges={range_requests}")
                out3 = tmp3 / "stream_first_bisect.bin"
                self.assertEqual(out3.stat().st_size, total_len)
                self.assertEqual(hashlib.sha256(out3.read_bytes()).hexdigest(), expected_sha256)

            # Part D: Preempted worker paused/removed mid-bisection NEVER writes stale bisected progress to SQLite
            throttle_chunk0[0] = True
            in_bisect_ev = threading.Event()
            resume_bisect_ev = threading.Event()
            bisect_hook_fired = [False]
            orig_try_bisect = dl_mod._try_bisect_straggler

            def _preempted_bisect(*b_args: object, **b_kwargs: object) -> int | None:
                res_idx = orig_try_bisect(*b_args, **b_kwargs)  # type: ignore[arg-type]
                if res_idx is not None and not bisect_hook_fired[0]:
                    bisect_hook_fired[0] = True
                    in_bisect_ev.set()
                    resume_bisect_ev.wait(timeout=3.0)
                return res_idx

            with managed_download_manager(settings_overrides={"chunks_per_download": 4}) as (tmp4, db4, _cfg4, mgr4):
                race_it = DownloadItem(
                    url=f"{base_url}/stale_guard.bin",
                    filename="stale_guard.bin",
                    save_dir=str(tmp4),
                    total_bytes=total_len,
                    supports_range=True,
                )
                post_pause_progress_writes: list[str] = []
                paused_armed = [False]
                orig_upd_prog = db4.update_download_progress

                def _spy_upd_prog(did: str, **kw: object) -> None:
                    if paused_armed[0] and did == race_it.id:
                        post_pause_progress_writes.append(did)
                    orig_upd_prog(did, **kw)  # type: ignore[arg-type]

                with (
                    patch.object(dl_mod, "_try_bisect_straggler", side_effect=_preempted_bisect),
                    patch.object(db4, "update_download_progress", side_effect=_spy_upd_prog),
                ):
                    mgr4.enqueue_items([race_it])
                    self.assertTrue(in_bisect_ev.wait(timeout=5.0), "Timed out waiting for bisection hook")
                    mgr4.pause(race_it.id)
                    paused_armed[0] = True
                    resume_bisect_ev.set()
                    wait_for_status(mgr4, race_it.id, ("paused", "completed"), timeout=5.0)
                    deadline_r = time.monotonic() + 3.0
                    while time.monotonic() < deadline_r and race_it.id in mgr4._active_threads:
                        t_r = mgr4._active_threads.get(race_it.id)
                        if t_r is None or not t_r.is_alive():
                            break
                        time.sleep(0.03)
                self.assertEqual(
                    post_pause_progress_writes,
                    [],
                    "Preempted _persist_bisected_chunks_* must not call db.update_download_progress after pause()",
                )

    # ------------------------------------------------------------------
    # 6. 32-Chunk High-BDP Transfer + TCP_NODELAY Verification
    # ------------------------------------------------------------------

    def test_32_chunk_high_bdp_download_and_tcp_nodelay_transport(self) -> None:
        """AppSettings supports up to 32 chunks, make_http_client enables TCP_NODELAY safely,
        and a 32-chunk parallel download completes with exact SHA-256 verification."""
        self.assertEqual(MAX_CHUNKS_PER_DOWNLOAD, 32)
        self.assertEqual(AppSettings().chunks_per_download, 3)
        self.assertEqual(AppSettings.from_dict({"chunks_per_download": 32}).chunks_per_download, 32)
        self.assertEqual(AppSettings.from_dict({"chunks_per_download": 64}).chunks_per_download, 32)
        self.assertEqual(AppSettings.from_dict({"chunks_per_download": 0}).chunks_per_download, 1)

        # Verify TCP_NODELAY socket option on real client and safe no-op on MockTransport
        with make_http_client() as real_cli:
            pool_opts = list(getattr(real_cli._transport._pool, "_socket_options", None) or [])
            self.assertIn((socket.IPPROTO_TCP, socket.TCP_NODELAY, 1), pool_opts)
        with make_http_client(transport=httpx.MockTransport(lambda _r: httpx.Response(200))) as mock_cli:
            resp_m = mock_cli.get("https://example.com/ok")
            apply_stream_tcp_nodelay(resp_m)  # Must never raise on MockTransport
        apply_stream_tcp_nodelay(None)

        # End-to-end 32-chunk parallel HTTP download with SHA-256 check
        payload_32 = os.urandom(4 * 1024 * 1024 + 509)  # Non-aligned ~4 MiB across 32 byte-range slices
        expected_sha = hashlib.sha256(payload_32).hexdigest()
        seen_ranges: list[tuple[int, int]] = []
        rng_lock = threading.Lock()

        class _Range32Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                rng = self.headers.get("Range") or ""
                m = re.match(r"bytes=(\d+)-(\d*)", rng)
                if m:
                    s = int(m.group(1))
                    e = min(len(payload_32) - 1, int(m.group(2)) if m.group(2) else len(payload_32) - 1)
                    with rng_lock:
                        seen_ranges.append((s, e))
                    body = payload_32[s : e + 1]
                    self.send_response(206)
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Content-Range", f"bytes {s}-{e}/{len(payload_32)}")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(200)
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Length", str(len(payload_32)))
                self.end_headers()
                self.wfile.write(payload_32)

        with local_http_server(_Range32Handler) as (_srv, _port, base_url):
            with managed_download_manager(settings_overrides={"chunks_per_download": 32}) as (tmp, _db, _cfg, mgr):
                it = DownloadItem(
                    url=f"{base_url}/high_bdp_32.bin",
                    filename="high_bdp_32.bin",
                    save_dir=str(tmp),
                    total_bytes=len(payload_32),
                    supports_range=True,
                )
                mgr.enqueue_items([it])
                fin = wait_for_status(mgr, it.id, ("completed", "failed"), timeout=15.0)
                self.assertEqual(fin["status"], "completed", f"32-chunk download failed: {fin.get('error')}")
                self.assertEqual(len({s for s, _e in seen_ranges}), 32)
                digest = mgr.compute_sha256(it.id)
                self.assertEqual(digest, expected_sha)


if __name__ == "__main__":
    unittest.main()
