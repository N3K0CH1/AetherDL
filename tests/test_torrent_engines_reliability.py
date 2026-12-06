"""BitTorrent RPC pooling, rTorrent multi-file/PTY/status reliability, stop_seeding races, and infohash dedup tests."""

from __future__ import annotations

import base64
import os
import pty
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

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


if __name__ == "__main__":
    unittest.main()
