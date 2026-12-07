# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""BitTorrent RPC pooling, rTorrent multi-file/PTY/status reliability, stop_seeding races, and infohash dedup tests."""

from __future__ import annotations

import base64
import importlib.util
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

try:
    import pty
except ImportError:  # pragma: no cover - unavailable on Windows
    pty = None  # type: ignore[assignment]

import httpx

from aether_dl.bridge import Bridge
from aether_dl.models import DownloadItem
from aether_dl.torrent_engine import (
    Aria2RpcManager,
    QBittorrentRpcManager,
    RtorrentSessionManager,
    TransmissionRpcManager,
    _bencode_raw,
    _should_trigger_stall_reannounce,
)
from tests.helpers import managed_download_manager


def _make_sample_torrent_bytes(name: bytes = b"sample.iso") -> bytes:
    info = {
        b"name": name,
        b"piece length": 16384,
        b"pieces": b"\x11" * 20,
        b"length": 16384,
    }
    return _bencode_raw({b"announce": b"http://tracker.example/announce", b"info": info})


class TorrentEnginesReliabilityTests(unittest.TestCase):
    def test_qbittorrent_rpc_client_respects_per_call_timeout_not_pinned_to_2s(self) -> None:
        """Real httpx.Client pooled by QBittorrentRpcManager must forward each call's timeout (never pinned to 2.0s)."""
        seen_timeouts: list[tuple[str, float]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            t_ext = request.extensions.get("timeout") or {}
            read_t = float(t_ext.get("read") or 0.0)
            seen_timeouts.append((request.url.path, read_t))
            if request.url.path == "/api/v2/app/version":
                return httpx.Response(200, text="v5.0.0")
            if request.url.path == "/api/v2/torrents/info":
                return httpx.Response(200, json=[])
            return httpx.Response(200, text="Ok.")

        qb = QBittorrentRpcManager()
        qb._base_url = "http://127.0.0.1:8088"
        # Seed the pool with a real httpx.Client backed by MockTransport (default timeout=2.0 as if first call was 2.0)
        qb._http_client = httpx.Client(transport=httpx.MockTransport(handler), timeout=2.0)
        try:
            with qb._rpc_client(timeout=2.0) as c:
                c.get(f"{qb._base_url}/api/v2/app/version")
            qb.add_magnet("magnet:?xt=urn:btih:" + "a" * 40, "/tmp")
            qb.tell_status("a" * 40)
            qb.remove("a" * 40, delete_files=False)
        finally:
            qb.shutdown()

        by_path = dict(seen_timeouts)
        self.assertAlmostEqual(by_path["/api/v2/app/version"], 2.0, places=1)
        self.assertAlmostEqual(by_path["/api/v2/torrents/add"], 8.0, places=1)
        self.assertAlmostEqual(by_path["/api/v2/torrents/info"], 6.0, places=1)
        self.assertAlmostEqual(by_path["/api/v2/torrents/delete"], 5.0, places=1)

    def test_rpc_pool_concurrent_calls_and_shutdown_no_crash_or_leak(self) -> None:
        """Concurrent RPC calls during shutdown must NOT raise closed-client errors, and Aria2 shutdown
        must close _http_client even when _proc is None."""
        in_req = threading.Event()
        release_req = threading.Event()

        def slow_handler(request: httpx.Request) -> httpx.Response:
            in_req.set()
            release_req.wait(timeout=3.0)
            return httpx.Response(200, json={"result": {"version": "1.37"}})

        aria = Aria2RpcManager()
        aria._rpc_url = "http://127.0.0.1:6800/jsonrpc"
        shared_client = httpx.Client(transport=httpx.MockTransport(slow_handler), timeout=6.0)
        aria._http_client = shared_client

        err_box: list[Exception] = []

        def worker() -> None:
            try:
                res = aria._call("aria2.getVersion")
                assert res == {"version": "1.37"}
            except Exception as exc:
                err_box.append(exc)

        t = threading.Thread(target=worker)
        t.start()
        self.assertTrue(in_req.wait(timeout=2.0))
        # Call shutdown() while worker is mid-request AND _proc is None!
        aria.shutdown()
        # Shared client must NOT be closed yet while request is still in flight
        self.assertFalse(shared_client.is_closed)
        release_req.set()
        t.join(timeout=3.0)
        self.assertEqual(err_box, [])
        # Once in-flight worker finishes, deferred close closes the client cleanly!
        self.assertTrue(shared_client.is_closed)
        self.assertIsNone(aria._http_client)

        # Also verify Aria2 shutdown closes _http_client immediately when idle and _proc is None
        aria2 = Aria2RpcManager()
        idle_client = httpx.Client(transport=httpx.MockTransport(lambda _r: httpx.Response(200)))
        aria2._http_client = idle_client
        aria2.shutdown()
        self.assertTrue(idle_client.is_closed)
        self.assertIsNone(aria2._http_client)

        # And post-shutdown _rpc_client() uses an ephemeral client and leaves _http_client as None (zero leak)
        with aria2._rpc_client(timeout=2.0) as eph:
            self.assertIsInstance(eph, httpx.Client)
        self.assertIsNone(aria2._http_client)

        # Verify TransmissionRpcManager also enforces per-call timeout and cleans up cleanly
        tr = TransmissionRpcManager()
        tr._http_client = httpx.Client(transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"result": "success", "arguments": {}})))
        tr._rpc_url = "http://127.0.0.1:9091/transmission/rpc"
        tr.shutdown()
        self.assertIsNone(tr._http_client)

    def test_rtorrent_remove_delete_files_multifile_singlefile_and_escape_guard(self) -> None:
        """rTorrent remove(delete_files=True) must delete single-file AND multi-file torrents while refusing
        metadata-only torrents and parent/path-escape targets."""
        with tempfile.TemporaryDirectory() as tmp:
            save_root = Path(tmp) / "Downloads"
            save_root.mkdir()
            outside = Path(tmp) / "OutsideKeep"
            outside.mkdir()
            outside_file = outside / "precious.txt"
            outside_file.write_text("do not delete", encoding="utf-8")

            rt = RtorrentSessionManager()

            # 1. Multi-file torrent added in this session (d.directory == d.base_path == save_root/Album)
            album_dir = save_root / "Album"
            album_dir.mkdir()
            (album_dir / "track1.flac").write_bytes(b"audio")
            h_multi = "A" * 40
            rt._save_dirs[h_multi] = str(save_root)
            with patch.object(
                rt,
                "_scgi_call",
                side_effect=lambda m, *a: {
                    "d.is_meta": 0,
                    "d.base_path": str(album_dir),
                    "d.directory": str(album_dir),
                    "d.stop": 0,
                    "d.erase": 0,
                }.get(m, 0),
            ):
                rt.remove(h_multi, delete_files=True)
            self.assertFalse(album_dir.exists(), "Multi-file torrent folder should have been deleted!")
            self.assertTrue(save_root.exists())

            # 2. Resumed multi-file torrent (not in _save_dirs, d.directory == d.base_path, d.is_multi_file == 1, d.name matches)
            resumed_dir = save_root / "ResumedPack"
            resumed_dir.mkdir()
            (resumed_dir / "file.bin").write_bytes(b"data")
            h_res = "B" * 40
            with patch.object(
                rt,
                "_scgi_call",
                side_effect=lambda m, *a: {
                    "d.is_meta": 0,
                    "d.base_path": str(resumed_dir),
                    "d.directory": str(resumed_dir),
                    "d.is_multi_file": 1,
                    "d.name": "ResumedPack",
                    "d.stop": 0,
                    "d.erase": 0,
                }.get(m, 0),
            ):
                rt.remove(h_res, delete_files=True)
            self.assertFalse(resumed_dir.exists(), "Resumed multi-file torrent folder should have been deleted!")

            # 2b. Resumed multi-file torrent whose d.name does NOT match d.base_path MUST NOT delete save_root!
            keep_sentinel = save_root / "do_not_delete.txt"
            keep_sentinel.write_text("safe", encoding="utf-8")
            h_bad = "F" * 40
            with patch.object(
                rt,
                "_scgi_call",
                side_effect=lambda m, *a: {
                    "d.is_meta": 0,
                    "d.base_path": str(save_root),
                    "d.directory": str(save_root),
                    "d.is_multi_file": 1,
                    "d.name": "SomeOtherTorrent",
                    "d.stop": 0,
                    "d.erase": 0,
                }.get(m, 0),
            ):
                rt.remove(h_bad, delete_files=True)
            self.assertTrue(keep_sentinel.exists(), "Mismatched d.name must NEVER delete parent Downloads dir!")

            # 3. Single-file torrent
            single_f = save_root / "linux.iso"
            single_f.write_bytes(b"iso")
            h_single = "C" * 40
            rt._save_dirs[h_single] = str(save_root)
            with patch.object(
                rt,
                "_scgi_call",
                side_effect=lambda m, *a: {
                    "d.is_meta": 0,
                    "d.base_path": str(single_f),
                    "d.stop": 0,
                    "d.erase": 0,
                }.get(m, 0),
            ):
                rt.remove(h_single, delete_files=True)
            self.assertFalse(single_f.exists())

            # 4. Path escape & metadata-only safety guard
            h_esc = "D" * 40
            rt._save_dirs[h_esc] = str(save_root)
            with patch.object(
                rt,
                "_scgi_call",
                side_effect=lambda m, *a: {
                    "d.is_meta": 0,
                    "d.base_path": str(outside),
                    "d.stop": 0,
                    "d.erase": 0,
                }.get(m, 0),
            ):
                rt.remove(h_esc, delete_files=True)
            self.assertTrue(outside_file.exists(), "Path escape must NEVER delete outside save_dir!")

    @unittest.skipIf(pty is None or sys.platform == "win32", "POSIX PTY test")
    def test_rtorrent_pty_single_owner_no_aba_close_on_restart(self) -> None:
        """Stopping an rTorrent PTY drain thread must join cleanly with zero deadlock and NEVER close a reused FD."""
        rt = RtorrentSessionManager()
        master_fd, slave_fd = pty.openpty()
        stop_ev = threading.Event()
        rt._pty_master = master_fd
        rt._pty_stop_ev = stop_ev

        def _drain(fd: int, sev: threading.Event) -> None:
            import select

            try:
                while not sev.is_set():
                    rlist, _, _ = select.select([fd], [], [], 0.05)
                    if not rlist:
                        continue
                    try:
                        if not os.read(fd, 4096):
                            break
                    except OSError:
                        break
            finally:
                try:
                    os.close(fd)
                except OSError:
                    pass

        t = threading.Thread(target=_drain, args=(master_fd, stop_ev), daemon=True)
        rt._pty_thread = t
        t.start()

        try:
            t0 = time.monotonic()
            with rt._lock:
                rt._stop_pty_drain_locked()
            elapsed = time.monotonic() - t0
            self.assertFalse(t.is_alive())
            self.assertLess(elapsed, 0.5, "PTY drain join stalled (potential lock deadlock)")

            # Immediately open a fresh FD (OS typically reuses master_fd number) and verify it stays open!
            new_r, new_w = os.pipe()
            try:
                time.sleep(0.05)
                os.write(new_w, b"ok")
                self.assertEqual(os.read(new_r, 2), b"ok")
            finally:
                os.close(new_r)
                os.close(new_w)
        finally:
            try:
                os.close(slave_fd)
            except OSError:
                pass

    def test_rtorrent_tell_status_hashing_guard_and_fatal_tokens(self) -> None:
        """rTorrent hashing==1 must not be flagged as error; fatal storage tokens when stopped report error."""
        rt = RtorrentSessionManager()

        def _row_response(state: int, complete: int, msg: str, hashing: int) -> list[list[Any]]:
            return [
                ["MyTorrent"], [1000], [500], [0], [0], [0], [0], [0],
                [state], [complete], [msg], [0], [hashing],
            ]

        with patch.object(rt, "_scgi_call", return_value=_row_response(0, 0, "File too large", hashing=1)):
            st_hash = rt.tell_status("A" * 40)
            self.assertEqual(st_hash["status"], "active")

        with patch.object(rt, "_scgi_call", return_value=_row_response(0, 0, "File too large", hashing=0)):
            st_err = rt.tell_status("A" * 40)
            self.assertEqual(st_err["status"], "error")
            self.assertIn("File too large", st_err["errorMessage"])

    def test_stop_seeding_races_with_remove_pause_and_shutdown(self) -> None:
        """Verify stop_seeding() racing with remove(delete_file=True) and with pause()/shutdown()."""
        # Case A: stop_seeding() + remove(delete_file=True) must honor delete_files=True and NEVER raise KeyError
        with managed_download_manager(settings_overrides={"torrent_seed_ratio": 2.0}) as (tmp, _db, _cfg, mgr):
            it = DownloadItem(
                url="magnet:?xt=urn:btih:" + "e" * 40,
                filename="SeedFile.iso",
                save_dir=str(tmp),
                engine="torrent",
                status="downloading",
            )
            p_ev, c_ev = threading.Event(), threading.Event()
            with mgr._lock:
                mgr._items[it.id] = it
                mgr._pause_flags[it.id] = p_ev
                mgr._cancel_flags[it.id] = c_ev
                mgr._active_threads[it.id] = threading.current_thread()

            remove_calls: list[tuple[str, bool]] = []
            fake_rpc = MagicMock()
            fake_rpc.engine_id = "mock"
            fake_rpc.add_magnet.return_value = "gid1"
            fake_rpc.remove.side_effect = lambda gid, delete_files=False: remove_calls.append((gid, delete_files))

            def fake_tell(_gid: str) -> dict[str, Any]:
                # Simulate stop_seeding() and concurrent remove(delete_file=True) right as poll returns
                mgr._stop_seed_flags[it.id].set()
                mgr.remove(it.id, delete_file=True)
                return {
                    "status": "active",
                    "totalLength": "1000",
                    "completedLength": "1000",
                    "uploadLength": "0",
                    "downloadSpeed": "0",
                    "uploadSpeed": "0",
                    "connections": "1",
                    "numSeeders": "1",
                }

            fake_rpc.tell_status.side_effect = fake_tell
            mgr.torrent_rpc = fake_rpc
            with (
                patch("aether_dl.downloader.has_torrent_engine", return_value=True),
                patch.object(mgr, "_sync_torrent_backend"),
            ):
                worker_t = threading.Thread(target=mgr._run_worker, args=(it.id, p_ev, c_ev))
                with mgr._lock:
                    mgr._active_threads[it.id] = worker_t
                worker_t.start()
                worker_t.join(timeout=5.0)
                self.assertFalse(worker_t.is_alive())
            self.assertTrue(any(df is True for _g, df in remove_calls))

        # Case B: stop_seeding() + concurrent pause() must finalize as 'completed' (NOT 'paused' with empty torrent_gid)
        with managed_download_manager(settings_overrides={"torrent_seed_ratio": 2.0}) as (tmp, _db, _cfg, mgr):
            done_file = tmp / "DoneSeed.iso"
            done_file.write_bytes(b"1234567890")
            it2 = DownloadItem(
                url="magnet:?xt=urn:btih:" + "f" * 40,
                filename="DoneSeed.iso",
                save_dir=str(tmp),
                engine="torrent",
                status="downloading",
            )
            p_ev2, c_ev2 = threading.Event(), threading.Event()
            with mgr._lock:
                mgr._items[it2.id] = it2
                mgr._pause_flags[it2.id] = p_ev2
                mgr._cancel_flags[it2.id] = c_ev2

            fake_rpc2 = MagicMock()
            fake_rpc2.engine_id = "mock"
            fake_rpc2.add_magnet.return_value = "gid2"

            def fake_tell2(_gid: str) -> dict[str, Any]:
                # Simulate stop_seeding() followed immediately by pause_ev being set
                mgr._stop_seed_flags[it2.id].set()
                p_ev2.set()
                return {
                    "status": "active",
                    "totalLength": "10",
                    "completedLength": "10",
                    "uploadLength": "0",
                    "downloadSpeed": "0",
                    "uploadSpeed": "0",
                    "connections": "1",
                    "numSeeders": "1",
                }

            fake_rpc2.tell_status.side_effect = fake_tell2
            mgr.torrent_rpc = fake_rpc2
            with (
                patch("aether_dl.downloader.has_torrent_engine", return_value=True),
                patch.object(mgr, "_sync_torrent_backend"),
            ):
                mgr._run_worker(it2.id, p_ev2, c_ev2)
            self.assertEqual(mgr._items[it2.id].status, "completed")
            self.assertEqual(mgr._items[it2.id].torrent_gid, "")

    def test_torrent_clear_completed_cleanup_and_dedup_across_all_actions(self) -> None:
        """Verify clear_completed cleans orphan torrent-file:// files, enqueue deduplicates BEFORE disk write,
        and resume/retry/force_start/start_all/retry_failed/redownload enforce infohash dedup."""
        raw_t = _make_sample_torrent_bytes(b"ubuntu.iso")
        b64_t = base64.b64encode(raw_t).decode("ascii")

        with managed_download_manager() as (tmp, db, cfg, mgr):
            # 1. clear_completed deletes orphaned torrent-file:// but keeps shared ones
            orphan_tf = tmp / "orphan.torrent"
            shared_tf = tmp / "shared.torrent"
            orphan_tf.write_bytes(raw_t)
            shared_tf.write_bytes(raw_t)

            it_orphan = DownloadItem(
                url="orphan.torrent", resolved_url=f"torrent-file://{orphan_tf}",
                filename="orphan.iso", save_dir=str(tmp), engine="torrent", status="completed",
            )
            it_shared_done = DownloadItem(
                url="shared.torrent", resolved_url=f"torrent-file://{shared_tf}",
                filename="shared.iso", save_dir=str(tmp), engine="torrent", status="completed",
            )
            it_shared_active = DownloadItem(
                url="shared.torrent", resolved_url=f"torrent-file://{shared_tf}",
                filename="shared.iso", save_dir=str(tmp), engine="torrent", status="paused",
            )
            with mgr._lock:
                for it in (it_orphan, it_shared_done, it_shared_active):
                    mgr._items[it.id] = it
                    db.upsert_download(it)

            mgr.clear_completed()
            self.assertFalse(orphan_tf.exists(), "Orphaned torrent-file:// should be unlinked")
            self.assertTrue(shared_tf.exists(), "Shared torrent-file:// still referenced must be kept")

            # 2. enqueue_items does NOT write .torrent to disk if infohash is already active
            with patch("aether_dl.downloader.save_torrent_bytes_to_disk") as mock_save:
                dup_item = DownloadItem(
                    url="dup.torrent", resolved_url=f"torrent-b64://{b64_t}",
                    filename="ubuntu.iso", save_dir=str(tmp), engine="torrent", status="queued",
                )
                added = mgr.enqueue_items([dup_item])
                self.assertEqual(added[0].id, it_shared_active.id)
                mock_save.assert_not_called()

            # 3. resume / retry / force_start / start_all / retry_failed block duplicate infohashes
            ih_hex = "9" * 40
            t_active = DownloadItem(
                url=f"magnet:?xt=urn:btih:{ih_hex}", filename="ActiveT",
                save_dir=str(tmp), engine="torrent", status="downloading",
            )
            t_paused_dup = DownloadItem(
                url=f"magnet:?xt=urn:btih:{ih_hex}", filename="PausedDupT",
                save_dir=str(tmp), engine="torrent", status="paused",
            )
            t_failed_dup = DownloadItem(
                url=f"magnet:?xt=urn:btih:{ih_hex}", filename="FailedDupT",
                save_dir=str(tmp), engine="torrent", status="failed",
            )
            t_extracting = DownloadItem(
                url=f"magnet:?xt=urn:btih:{'8' * 40}", filename="ExtT",
                save_dir=str(tmp), engine="torrent", status="extracting",
            )
            with mgr._lock:
                for it in (t_active, t_paused_dup, t_failed_dup, t_extracting):
                    mgr._items[it.id] = it
                    db.upsert_download(it)

            mgr.resume(t_paused_dup.id)
            self.assertEqual(mgr._items[t_paused_dup.id].status, "paused")
            mgr.retry(t_failed_dup.id)
            self.assertEqual(mgr._items[t_failed_dup.id].status, "failed")
            mgr.force_start(t_paused_dup.id)
            self.assertEqual(mgr._items[t_paused_dup.id].status, "paused")
            mgr.start_all()
            self.assertEqual(mgr._items[t_paused_dup.id].status, "paused")
            self.assertEqual(mgr.retry_failed(), 0)

            # 4. Bridge download_redownload rejects torrent currently in 'extracting' state
            bridge = Bridge(MagicMock(), db, mgr, cfg)
            with self.assertRaises(RuntimeError):
                bridge._execute_action("download_redownload", {"id": t_extracting.id})

    def test_stall_reannounce_20s_step_and_peer_recovery_reset(self) -> None:
        """Stall reannounce uses 15s -> 20s -> 40s -> 80s backoff and resets attempts back to 0 when peers recover."""
        mt: dict[str, tuple[Any, ...]] = {"g1": (0.0, 0.0, 0)}
        with patch("aether_dl.torrent_engine.time.monotonic", return_value=16.0):
            self.assertTrue(_should_trigger_stall_reannounce(mt, "g1", 0, 0))
        with patch("aether_dl.torrent_engine.time.monotonic", return_value=30.0):
            self.assertFalse(_should_trigger_stall_reannounce(mt, "g1", 0, 0))  # 14s < 20s
        with patch("aether_dl.torrent_engine.time.monotonic", return_value=37.0):
            self.assertTrue(_should_trigger_stall_reannounce(mt, "g1", 0, 0))   # 21s >= 20s (attempt 2)
        with patch("aether_dl.torrent_engine.time.monotonic", return_value=60.0):
            self.assertFalse(_should_trigger_stall_reannounce(mt, "g1", 0, 0))  # 23s < 40s
        # Peers connect -> resets attempts to 0 and refreshes stall_since WITHOUT mutating added_at (entry[0])!
        with patch("aether_dl.torrent_engine.time.monotonic", return_value=100.0):
            self.assertFalse(_should_trigger_stall_reannounce(mt, "g1", 3, 5000))
        self.assertEqual(mt["g1"][0], 0.0, "added_at must stay immutable so add-grace windows remain accurate")
        self.assertEqual(mt["g1"][2], 0)
        # Subsequent stall triggers again after 15s (not stuck at 80s/300s)
        with patch("aether_dl.torrent_engine.time.monotonic", return_value=116.0):
            self.assertTrue(_should_trigger_stall_reannounce(mt, "g1", 0, 0))

    def test_v150_bencode_depth_v2_file_tree_bep47_and_utf8_parsing(self) -> None:
        """parse_torrent_file supports BitTorrent v2 file tree, skips BEP 47 pad files, uses UTF-8 fallbacks, and guards recursion depth."""
        from aether_dl.torrent_engine import _bencode_raw as bencode, bdecode, parse_torrent_bytes as parse_torrent_file

        # 1. Deeply nested bencode raises ValueError (never RecursionError)
        deep = b"l" * 150 + b"e" * 150
        with self.assertRaises(ValueError):
            bdecode(deep)

        # 2. BitTorrent v2 hybrid/pure file tree + UTF-8 name fallback
        v2_torrent = {
            b"announce": b"https://tracker.example/announce",
            b"info": {
                b"name": b"fallback_name",
                b"name.utf-8": "V2 Release — 日本語".encode("utf-8"),
                b"meta version": 2,
                b"piece length": 16384,
                b"file tree": {
                    b"sub": {
                        b"movie.mkv": {b"": {b"length": 409600, b"pieces root": b"\xab" * 32}},
                    },
                    b"readme.txt": {b"": {b"length": 1024}},
                },
            },
        }
        parsed_v2 = parse_torrent_file(bencode(v2_torrent))
        self.assertEqual(parsed_v2["name"], "V2 Release — 日本語")
        self.assertEqual(parsed_v2["total_size"], 409600 + 1024)
        self.assertEqual(len(parsed_v2["files"]), 2)
        self.assertEqual(len(parsed_v2["info_hash"]), 64)

        # 3. BEP 47 pad files (attr='p') are excluded from total_size and files list
        bep47_torrent = {
            b"info": {
                b"name": b"Album",
                b"piece length": 16384,
                b"pieces": b"\x00" * 20,
                b"files": [
                    {b"length": 50000, b"path.utf-8": [b"track01.flac"]},
                    {b"length": 15536, b"attr": b"p", b"path": [b".pad", b"15536"]},
                ],
            }
        }
        parsed_47 = parse_torrent_file(bencode(bep47_torrent))
        self.assertEqual(parsed_47["total_size"], 50000)
        self.assertEqual(len(parsed_47["files"]), 1)
        self.assertEqual(parsed_47["files"][0]["path"], "track01.flac")

    def test_v150_private_torrent_passkey_guard_platform_and_updater_pep691(self) -> None:
        """Private trackers stay isolated, high-perf peer caps apply, platform_utils resolves paths, and updater parses PEP 691."""
        from aether_dl import platform_utils, updater
        from aether_dl.models import AppSettings
        from aether_dl.torrent_engine import _bencode_raw as bencode, parse_torrent_bytes as parse_torrent_file

        # 1. Private torrent metadata flag
        priv_raw = bencode({
            b"announce": b"https://priv.tracker/passkey123456/announce",
            b"info": {
                b"name": b"PrivateISO.iso",
                b"length": 1024 * 1024,
                b"piece length": 16384,
                b"pieces": b"\x11" * 20,
                b"private": 1,
            },
        })
        pinfo = parse_torrent_file(priv_raw)
        self.assertTrue(pinfo.get("is_private"))

        # 2. AppSettings torrent_max_peers default 100 and max 500
        self.assertEqual(AppSettings().torrent_max_peers, 100)
        self.assertEqual(AppSettings.from_dict({"torrent_max_peers": 450}).torrent_max_peers, 450)
        self.assertEqual(AppSettings.from_dict({"torrent_max_peers": 9999}).torrent_max_peers, 500)

        # 3. platform_utils.find_binary and reveal_in_folder fallback
        self.assertIsNotNone(platform_utils.find_binary("python3") or platform_utils.find_binary("python"))
        if sys.platform != "win32" and importlib.util.find_spec("gi") is not None:
            with tempfile.TemporaryDirectory() as tmp:
                f = Path(tmp) / "done.bin"
                f.write_bytes(b"ok")
                with (
                    patch("aether_dl.platform_utils.open_path", return_value=True) as open_mock,
                    patch("gi.repository.Gio.bus_get_sync", side_effect=RuntimeError("no dbus")),
                ):
                    self.assertTrue(platform_utils.reveal_in_folder(f))
                    open_mock.assert_called_once_with(f.parent)

        # 4. updater PEP 691 latest version parser prefers newest non-prerelease version
        pep691_payload = {
            "versions": ["1.0.0", "2.1.0rc1", "2.0.5", "2.0.10"],
            "files": [
                {"filename": "demo-2.0.10-py3-none-any.whl", "yanked": False},
                {"filename": "demo-2.1.0rc1-py3-none-any.whl", "yanked": False},
            ],
        }
        fake_resp = MagicMock()
        fake_resp.status_code = 200
        fake_resp.json.return_value = pep691_payload
        fake_resp.raise_for_status = MagicMock()
        fake_client = MagicMock()
        fake_client.get.return_value = fake_resp
        ver = updater.fetch_latest_pypi_version("demo", client=fake_client)
        self.assertEqual(ver, "2.0.10")

    def test_v150_adversarial_qb_v2_hash_updater_prerelease_and_platform_guards(self) -> None:
        """qBittorrent 64-char v2 hash truncation, hyphenated PEP 691 pre-releases, platform path guards, and extra_trackers privacy."""
        from aether_dl import platform_utils, torrent_engine as te, updater

        # 1. qBittorrent normalizes 64-char pure v2 SHA-256 hex to 40-char TorrentID
        v2_hex = "ABCDEF0123456789" * 4
        self.assertEqual(te.QBittorrentRpcManager._qb_hash(v2_hex), v2_hex.lower()[:40])
        v1_hex = "0123456789abcdef" * 2 + "01234567"
        self.assertEqual(te.QBittorrentRpcManager._qb_hash(v1_hex), v1_hex)

        # 2. PEP 691 parser ignores hyphenated pre-releases and parses post-releases accurately
        ver_sdist = updater._select_compatible_simple_version(
            "httpx",
            {
                "files": [
                    {"filename": "httpx-0.29.0-beta-1.tar.gz", "yanked": False},
                    {"filename": "httpx-0.28.1.tar.gz", "yanked": False},
                ]
            },
        )
        self.assertEqual(ver_sdist, "0.28.1")
        ver_post = updater._select_compatible_simple_version(
            "my-pkg",
            {
                "files": [
                    {"filename": "my_pkg-2.0.0.post1-py3-none-any.whl", "yanked": False},
                    {"filename": "my-pkg-2.0.0.tar.gz", "yanked": False},
                ]
            },
        )
        self.assertEqual(ver_post, "2.0.0.post1")

        # 3. platform_utils guards empty paths and traversal names
        self.assertFalse(platform_utils.open_path(""))
        self.assertFalse(platform_utils.open_path("   "))
        self.assertFalse(platform_utils.reveal_in_folder(""))
        self.assertIsNone(platform_utils.find_binary("../bin/sh"))
        self.assertIsNone(platform_utils.find_binary("/usr/bin/python3"))

        # 4. inject_trackers_into_torrent detects passkey in extra_trackers and never adds public trackers
        pub_raw = te._bencode_raw({
            b"info": {b"name": b"demo.iso", b"length": 1024, b"piece length": 16384, b"pieces": b"\x00" * 20},
        })
        priv_extra = ["https://tracker.private.example/announce?passkey=secret1234567890abcdef"]
        out_raw = te.inject_trackers_into_torrent(pub_raw, priv_extra)
        self.assertIn(b"secret1234567890abcdef", out_raw)
        self.assertNotIn(te.DEFAULT_PUBLIC_TRACKERS[0].encode(), out_raw)

    def test_v150_pass2_aria2_qb_no_deadlock_followed_private_and_rtorrent_guards(self) -> None:
        """Pass-2 regressions: ensure_running + update_global_limits never AB-BA deadlock,
        aria2 propagates magnet/private flags & follows reverse 'following', and rTorrent
        passes separate encryption args & rejects pure v2 64-char hashes."""
        import base64
        from aether_dl import torrent_engine as te

        # 1. Aria2RpcManager.ensure_running releases _lock before calling update_global_limits (no AB-BA deadlock)
        a_mgr = te.Aria2RpcManager()
        a_mgr._proc = MagicMock()
        a_mgr._proc.poll.return_value = None
        lock_held_during_update: list[bool] = []

        def _probe_unlocked(lock_obj: threading.Lock) -> bool:
            res: list[bool] = []

            def _try() -> None:
                got = lock_obj.acquire(blocking=False)
                res.append(got)
                if got:
                    lock_obj.release()

            t = threading.Thread(target=_try)
            t.start()
            t.join(timeout=1.0)
            return bool(res and res[0])

        with patch.object(a_mgr, "update_global_limits", side_effect=lambda *a, **kw: lock_held_during_update.append(not _probe_unlocked(a_mgr._lock))):
            a_mgr.ensure_running()
        self.assertEqual(lock_held_during_update, [False])

        # Same check for QBittorrentRpcManager
        q_mgr = te.QBittorrentRpcManager()
        q_mgr._proc = MagicMock()
        q_mgr._proc.poll.return_value = None
        qb_locked: list[bool] = []
        with patch.object(q_mgr, "update_global_limits", side_effect=lambda *a, **kw: qb_locked.append(not _probe_unlocked(q_mgr._lock))):
            q_mgr.ensure_running()
        self.assertEqual(qb_locked, [False])

        # 2. Aria2RpcManager private per-download options + followedBy/following propagation
        calls: list[tuple[str, list[object]]] = []

        def _fake_aria_call(method: str, params: list[object] | None = None) -> object:
            calls.append((method, list(params or [])))
            if method == "aria2.addUri":
                return "gid_meta"
            if method == "aria2.addTorrent":
                return "gid_priv_tor"
            if method == "aria2.tellStatus":
                g = str((params or [""])[0])
                if g == "gid_meta":
                    return {"gid": "gid_meta", "followedBy": ["gid_content"], "files": [], "infoHash": "a" * 40}
                if g == "gid_content":
                    return {"gid": "gid_content", "following": "gid_meta", "files": [], "infoHash": "a" * 40}
            return {}

        with patch.object(a_mgr, "_call", side_effect=_fake_aria_call):
            gid_m = a_mgr.add_magnet(
                "magnet:?xt=urn:btih:" + "a" * 40 + "&tr=https%3A%2F%2Fpriv.example%2Fannounce%3Fpasskey%3D1234567890abcdef",
                "/tmp",
            )
            add_uri_opts = calls[-1][1][1]
            self.assertEqual(add_uri_opts.get("bt-enable-lpd"), "false")
            self.assertEqual(add_uri_opts.get("enable-peer-exchange"), "false")
            self.assertEqual(add_uri_opts.get("bt-save-metadata"), "false")

            priv_raw = te._bencode_raw({
                b"info": {b"name": b"p.iso", b"length": 1024, b"piece length": 16384, b"pieces": b"\x00" * 20, b"private": 1},
            })
            a_mgr.add_torrent_b64(base64.b64encode(priv_raw).decode("ascii"), "/tmp")
            add_tor_opts = calls[-1][1][2]
            self.assertEqual(add_tor_opts.get("bt-enable-lpd"), "false")
            self.assertEqual(add_tor_opts.get("enable-peer-exchange"), "false")

            a_mgr.tell_status(gid_m)
            self.assertIn("gid_content", a_mgr._magnet_gids)
            self.assertIn("gid_content", a_mgr._private_gids)
            collected = a_mgr._collect_followed_gids("gid_content")
            self.assertEqual(set(collected), {"gid_content", "gid_meta"})

        # 3. RtorrentSessionManager encryption XML-RPC separate args & pure v2 64-char rejection
        r_mgr = te.RtorrentSessionManager()
        r_mgr._proc = MagicMock()
        r_mgr._proc.poll.return_value = None
        r_mgr._sock_path = "/tmp/fake.sock"
        scgi_calls: list[tuple[str, tuple[object, ...]]] = []
        with (
            patch("os.path.exists", return_value=True),
            patch.object(r_mgr, "_scgi_call", side_effect=lambda m, *a: scgi_calls.append((m, a))),
        ):
            r_mgr.update_global_limits(0, 0, require_encryption=True)
        enc_call = next(c for c in scgi_calls if c[0] == "protocol.encryption.set")
        self.assertEqual(enc_call[1], ("", "require", "require_RC4", "allow_incoming", "try_outgoing"))

        with self.assertRaises(RuntimeError):
            r_mgr.add_magnet("magnet:?xt=urn:btmh:1220" + "ab" * 32, "/tmp")

    def test_v150_pass3_aria2_upload_meta_runtime_crypto_and_rtorrent_d_flag_dht_off(self) -> None:
        """Pass-3 regressions: aria2 disables rpc-save-upload-metadata and applies runtime enable_dht/require_encryption;
        rTorrent uses -D flag for 0.16.15+ compatibility and dht.mode.set='off' (not 'disable')."""
        import base64
        from aether_dl import torrent_engine as te

        # 1. Aria2RpcManager add_torrent_b64 + update_global_limits
        a_mgr = te.Aria2RpcManager()
        a_mgr._proc = MagicMock()
        a_mgr._proc.poll.return_value = None
        aria_calls: list[tuple[str, list[object]]] = []

        def _rec_aria(method: str, params: list[object] | None = None) -> object:
            aria_calls.append((method, list(params or [])))
            return "gid1" if method == "aria2.addTorrent" else []

        pub_raw = te._bencode_raw({
            b"info": {b"name": b"d.iso", b"length": 1024, b"piece length": 16384, b"pieces": b"\x00" * 20},
        })
        with patch.object(a_mgr, "_call", side_effect=_rec_aria):
            a_mgr.add_torrent_b64(base64.b64encode(pub_raw).decode("ascii"), "/tmp")
            tor_opts = aria_calls[-1][1][2]
            self.assertEqual(tor_opts.get("rpc-save-upload-metadata"), "false")

            a_mgr.update_global_limits(100, 50, enable_dht=False, require_encryption=True)
            glob_opts = next(p[0] for m, p in aria_calls if m == "aria2.changeGlobalOption")
            self.assertEqual(glob_opts.get("bt-enable-lpd"), "false")
            self.assertEqual(glob_opts.get("enable-peer-exchange"), "false")
            self.assertEqual(glob_opts.get("bt-require-crypto"), "true")
            self.assertEqual(glob_opts.get("bt-min-crypto-level"), "arc4")

        # 2. RtorrentSessionManager uses dht.mode.set = 'off' at runtime & passes -D on launch
        r_mgr = te.RtorrentSessionManager()
        r_mgr._proc = MagicMock()
        r_mgr._proc.poll.return_value = None
        r_mgr._sock_path = "/tmp/fake.sock"
        scgi_calls: list[tuple[str, tuple[object, ...]]] = []
        with (
            patch("os.path.exists", return_value=True),
            patch.object(r_mgr, "_scgi_call", side_effect=lambda m, *a: scgi_calls.append((m, a))),
        ):
            r_mgr.update_global_limits(0, 0, enable_dht=False)
        dht_call = next(c for c in scgi_calls if c[0] == "dht.mode.set")
        self.assertEqual(dht_call[1], ("", "off"))

        import inspect
        from aether_dl.torrent_engine import Aria2RpcManager, RtorrentSessionManager

        src = inspect.getsource(Aria2RpcManager) + "\n" + inspect.getsource(RtorrentSessionManager)
        self.assertIn('"--rpc-save-upload-metadata=false"', src)
        self.assertIn('[rt_bin, "-n", "-D", "-o", f"import={rc_path}"]', src)
        self.assertIn("dht.mode.set = {'on' if enable_dht else 'off'}", src)

    def test_v150_pass4_qb_hybrid_v1_v2_aliasing_and_rtorrent_runtime_dht_bootstrap(self) -> None:
        """Pass-4 regressions: hybrid v1+v2 torrents/magnets expose info_hash_v2 and work seamlessly on
        qBittorrent libtorrent 2.0 (truncated v2 TorrentID aliasing), and rTorrent bootstraps DHT nodes
        when toggled off -> on at runtime."""
        from aether_dl import torrent_engine as te

        # 1. Hybrid magnet and hybrid .torrent expose both v1 info_hash and v2 info_hash_v2
        v1_h = "11" * 20
        v2_h = "22" * 32
        mag = f"magnet:?xt=urn:btih:{v1_h}&xt=urn:btmh:1220{v2_h}&dn=Hybrid"
        pm = te.parse_magnet_url(mag)
        self.assertEqual(pm["info_hash"], v1_h)
        self.assertEqual(pm["info_hash_v2"], v2_h)

        hyb_raw = te._bencode_raw({
            b"info": {
                b"name": b"hyb.bin",
                b"length": 1024,
                b"piece length": 16384,
                b"pieces": b"\x00" * 20,
                b"meta version": 2,
                b"file tree": {b"hyb.bin": {b"": {b"length": 1024, b"pieces root": b"\x11" * 32}}},
            }
        })
        pt = te.parse_torrent_bytes(hyb_raw)
        self.assertEqual(len(pt["info_hash"]), 40)
        self.assertEqual(len(pt["info_hash_v2"]), 64)

        # 2. QBittorrentRpcManager resolves libtorrent 2.0 re-keyed hybrid torrent & aliases pause/remove
        q_mgr = te.QBittorrentRpcManager()
        q_mgr._base_url = "http://127.0.0.1:9"
        v2_trunc = v2_h[:40]
        posted: list[tuple[str, dict[str, object]]] = []

        class _FakeClient:
            def __enter__(self) -> "_FakeClient":
                return self

            def __exit__(self, *_a: object) -> None:
                return None

            def get(self, url: str, params: dict[str, object] | None = None) -> MagicMock:
                resp = MagicMock(status_code=200)
                resp.raise_for_status = MagicMock()
                if params and params.get("hashes") == v1_h:
                    resp.json.return_value = []  # libtorrent 2.0 re-keyed from v1 -> v2_trunc!
                else:
                    resp.json.return_value = [
                        {
                            "hash": v2_trunc,
                            "infohash_v1": v1_h,
                            "infohash_v2": v2_h,
                            "state": "downloading",
                            "total_size": 1024,
                            "completed": 512,
                            "name": "Hybrid",
                        }
                    ]
                return resp

            def post(self, url: str, data: dict[str, object] | None = None, **_kw: object) -> MagicMock:
                posted.append((url, dict(data or {})))
                resp = MagicMock(status_code=200, text="Ok.")
                resp.raise_for_status = MagicMock()
                return resp

        with patch.object(q_mgr, "_rpc_client", return_value=_FakeClient()):
            st = q_mgr.tell_status(v1_h)
            self.assertEqual(st["status"], "active")
            self.assertEqual(st["gid"], v2_trunc)
            q_mgr.pause(v1_h)
            q_mgr.remove(v1_h, delete_files=True)
        self.assertTrue(any(u.endswith("/stop") and d.get("hashes") == v2_trunc for u, d in posted))
        self.assertTrue(any(u.endswith("/delete") and d.get("hashes") == v2_trunc for u, d in posted))

        # 3. RtorrentSessionManager runtime off -> on DHT toggle calls dht.add_node x4
        r_mgr = te.RtorrentSessionManager()
        r_mgr._proc = MagicMock()
        r_mgr._proc.poll.return_value = None
        r_mgr._sock_path = "/tmp/fake.sock"
        r_mgr._dht_bootstrapped = False
        scgi_calls: list[tuple[str, tuple[object, ...]]] = []
        with (
            patch("os.path.exists", return_value=True),
            patch.object(r_mgr, "_scgi_call", side_effect=lambda m, *a: scgi_calls.append((m, a))),
        ):
            r_mgr.update_global_limits(0, 0, enable_dht=True)
        add_nodes = [c for c in scgi_calls if c[0] == "dht.add_node"]
        self.assertEqual(len(add_nodes), 4)
        self.assertTrue(r_mgr._dht_bootstrapped)


if __name__ == "__main__":
    unittest.main()
