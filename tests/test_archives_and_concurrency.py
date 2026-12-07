# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Archive encryption detection, multi-part concurrency, multi-file torrent extraction, and DB recovery tests."""

from __future__ import annotations

import shutil
import struct
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from aether_dl.database import Database
from aether_dl.downloader import (
    _DownloadCancelled,
    detect_archive_encryption,
    detect_archive_file_encryption,
    extract_archive,
)
from aether_dl.models import DownloadItem
from tests.helpers import (
    build_unencrypted_zip_with_nested_encrypted_lfh_signature,
    build_zip_bytes,
    build_zipcrypto_encrypted_zip,
    managed_download_manager,
    wait_for_status,
)


class ArchivesAndConcurrencyTests(unittest.TestCase):
    def test_unencrypted_zip_with_large_entry_and_nested_encrypted_lfh_does_not_false_positive(self) -> None:
        """An unencrypted ZIP whose >8KiB first entry contains PK\\x03\\x04 with bit 0 set in its raw payload
        must NOT falsely trigger encryption detection or refuse extraction when no passwords are saved."""
        raw_zip = build_unencrypted_zip_with_nested_encrypted_lfh_signature()
        self.assertFalse(detect_archive_encryption(raw_zip[:8192]))
        with tempfile.TemporaryDirectory() as tmp:
            zpath = Path(tmp) / "outer_plain.zip"
            zpath.write_bytes(raw_zip)
            self.assertFalse(detect_archive_file_encryption(zpath))
            out_dir = extract_archive(zpath, passwords=[])
            self.assertIsNotNone(out_dir)
            self.assertEqual((out_dir / "readme.txt").read_bytes(), b"plain ok")

    def test_streaming_data_descriptor_zip_still_detects_encrypted_second_entry(self) -> None:
        """Streaming ZIPs with bit 3 (0x0008) data descriptor & comp_sz=0 still walk forward to detect encrypted entries."""
        lfh1 = struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50, 20, 0x0008, 0, 0, 0, 0, 0, 0, 5, 0,
        ) + b"a.txt" + b"hello" + struct.pack("<IIII", 0x08074B50, 0, 5, 5)
        lfh2 = struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50, 20, 0x0001, 0, 0, 0, 0, 8, 8, 5, 0,
        ) + b"b.txt" + b"12345678"
        self.assertTrue(detect_archive_encryption(lfh1 + lfh2))

    def test_multifile_torrent_directory_extracts_all_archives_and_supports_set_archive_password(self) -> None:
        """Multi-file torrent folders must extract ALL top-level archives and support directory targets in set_archive_password."""
        plain_zip = build_zip_bytes({"one.txt": b"first-archive"})
        enc_zip = build_zipcrypto_encrypted_zip("two.txt", b"second-secret", "p4ss!")

        with managed_download_manager(settings_overrides={"auto_extract": True, "archive_passwords": []}) as (tmp, _db, _cfg, mgr):
            tdir = tmp / "TorrentRelease"
            tdir.mkdir()
            (tdir / "01_plain.zip").write_bytes(plain_zip)
            (tdir / "02_locked.zip").write_bytes(enc_zip)

            item = DownloadItem(
                url="magnet:?xt=urn:btih:" + "1" * 40,
                filename="TorrentRelease",
                save_dir=str(tmp),
                engine="torrent",
                auto_extract=True,
                status="downloading",
            )
            with mgr._lock:
                mgr._items[item.id] = item
                mgr.db.upsert_download(item)
                p_ev = threading.Event()
                c_ev = threading.Event()
                mgr._pause_flags[item.id] = p_ev
                mgr._cancel_flags[item.id] = c_ev

            with patch.object(mgr, "_download_torrent", return_value=tdir):
                mgr._run_worker(item.id, p_ev, c_ev)

            # First archive extracted; second flagged password_protected
            self.assertEqual((tdir / "01_plain" / "one.txt").read_bytes(), b"first-archive")
            self.assertTrue(mgr._items[item.id].password_protected)
            self.assertIn("password-protected", mgr._items[item.id].error.lower())

            # Now user enters password via set_archive_password on the multi-file directory item!
            res = mgr.set_archive_password(item.id, "p4ss!", save_to_list=True, extract_now=True)
            self.assertTrue(res["ok"])
            self.assertTrue(res["extracting"])

            fin = wait_for_status(mgr, item.id, ("completed",), timeout=10.0)
            self.assertEqual(fin["error"], "")
            self.assertEqual((tdir / "02_locked" / "two.txt").read_bytes(), b"second-secret")

    def test_multipart_archive_concurrent_finish_barrier_extracts_exactly_once(self) -> None:
        """Two multi-part archive volumes finishing at the exact same instant must ALWAYS trigger extraction
        exactly once (never 0 times due to both seeing sibling as 'downloading', never 2 times)."""
        for iteration in range(8):
            with self.subTest(iteration=iteration):
                with managed_download_manager(settings_overrides={"auto_extract": True}) as (tmp, _db, _cfg, mgr):
                    p1 = tmp / "pack.part1.rar"
                    p2 = tmp / "pack.part2.rar"
                    p1.write_bytes(b"Rar!\x1a\x07\x00" + b"0" * 64)
                    p2.write_bytes(b"Rar!\x1a\x07\x00" + b"1" * 64)

                    it1 = DownloadItem(url="http://x/1", filename=p1.name, save_dir=str(tmp), auto_extract=True, status="downloading")
                    it2 = DownloadItem(url="http://x/2", filename=p2.name, save_dir=str(tmp), auto_extract=True, status="downloading")
                    p_ev1, c_ev1 = threading.Event(), threading.Event()
                    p_ev2, c_ev2 = threading.Event(), threading.Event()
                    with mgr._lock:
                        mgr._items[it1.id] = it1
                        mgr._items[it2.id] = it2
                        mgr._pause_flags[it1.id] = p_ev1
                        mgr._cancel_flags[it1.id] = c_ev1
                        mgr._pause_flags[it2.id] = p_ev2
                        mgr._cancel_flags[it2.id] = c_ev2

                    barrier = threading.Barrier(2)
                    extract_calls: list[Path] = []
                    ext_lock = threading.Lock()

                    def fake_dl(did: str, _pe: threading.Event, _ce: threading.Event) -> Path:
                        barrier.wait(timeout=3.0)
                        return p1 if did == it1.id else p2

                    def fake_extract(arc_path: Path, **_kw: object) -> Path:
                        with ext_lock:
                            extract_calls.append(arc_path)
                        time.sleep(0.02)
                        return tmp / "pack"

                    with (
                        patch.object(mgr, "_download_http", side_effect=fake_dl),
                        patch("aether_dl.downloader.extract_archive", side_effect=fake_extract),
                    ):
                        t1 = threading.Thread(target=mgr._run_worker, args=(it1.id, p_ev1, c_ev1))
                        t2 = threading.Thread(target=mgr._run_worker, args=(it2.id, p_ev2, c_ev2))
                        t1.start()
                        t2.start()
                        t1.join(timeout=5.0)
                        t2.join(timeout=5.0)

                    self.assertEqual(len(extract_calls), 1, f"Expected exactly 1 extraction, got {extract_calls}")
                    self.assertEqual(extract_calls[0], p1)

    def test_set_archive_password_prevents_duplicate_extraction_and_handles_old_rar_split(self) -> None:
        """set_archive_password must reject duplicate concurrent extractions and recognize old-style .rar + .r00 sets."""
        with managed_download_manager(settings_overrides={"auto_extract": True}) as (tmp, _db, _cfg, mgr):
            # Old-style .rar + .r00 where .r00 is still downloading
            rar_v1 = tmp / "legacy.rar"
            rar_v1.write_bytes(b"Rar!\x1a\x07\x00" + b"0" * 64)
            it_v1 = DownloadItem(url="http://x/legacy.rar", filename="legacy.rar", save_dir=str(tmp), auto_extract=True, status="completed")
            it_r00 = DownloadItem(url="http://x/legacy.r00", filename="legacy.r00", save_dir=str(tmp), auto_extract=True, status="downloading")
            with mgr._lock:
                mgr._items[it_v1.id] = it_v1
                mgr._items[it_r00.id] = it_r00

            res_wait = mgr.set_archive_password(it_v1.id, "secret", extract_now=True)
            self.assertTrue(res_wait["ok"])
            self.assertFalse(res_wait["extracting"])  # waiting for .r00!

            # Duplicate concurrent extraction guard via _extracting_sets
            single_zip = tmp / "single.zip"
            single_zip.write_bytes(build_zipcrypto_encrypted_zip("a.txt", b"ok", "secret"))
            it_s = DownloadItem(url="http://x/single.zip", filename="single.zip", save_dir=str(tmp), auto_extract=True, status="completed")
            with mgr._lock:
                mgr._items[it_s.id] = it_s
                mgr._extracting_sets.add(str(single_zip.resolve()))
            with patch("aether_dl.downloader.extract_archive") as mock_ext:
                res_dup = mgr.set_archive_password(it_s.id, "secret", extract_now=True)
                self.assertTrue(res_dup["extracting"])
                mock_ext.assert_not_called()

            # Empty / "." / ".." filename must NEVER scan and extract the parent save_dir
            for bad_name in ("", ".", ".."):
                it_bad = DownloadItem(
                    url="http://x/bad", filename=bad_name, save_dir=str(tmp), auto_extract=True, status="completed"
                )
                with mgr._lock:
                    mgr._items[it_bad.id] = it_bad
                with self.assertRaises(FileNotFoundError):
                    mgr.set_archive_password(it_bad.id, "secret", extract_now=True)

    def test_extract_archive_cancel_check_stops_fallback_tool_and_password_respawn(self) -> None:
        """When cancel_check becomes True after the first extractor is killed, extract_archive must abort
        immediately without spawning fallback extractors or retrying remaining passwords."""
        with tempfile.TemporaryDirectory() as tmp:
            arc = Path(tmp) / "locked.7z"
            arc.write_bytes(b"7z\xbc\xaf\x27\x1c" + b"\x00" * 64)
            calls = 0
            cancelled = [False]

            def fake_run_cmd(*_args: object, **_kw: object) -> None:
                nonlocal calls
                calls += 1
                cancelled[0] = True
                raise RuntimeError("7z killed (-15)")

            with (
                patch("aether_dl.downloader.find_7z", return_value="/usr/bin/7z"),
                patch("aether_dl.downloader.shutil.which", return_value="/usr/bin/bsdtar"),
                patch("aether_dl.downloader._run_extractor_cmd", side_effect=fake_run_cmd),
            ):
                with self.assertRaises(_DownloadCancelled):
                    extract_archive(
                        arc,
                        passwords=["pw1", "pw2", "pw3"],
                        cancel_check=lambda: cancelled[0],
                    )
            self.assertEqual(calls, 1)
            self.assertFalse((Path(tmp) / "locked").exists())

    def test_database_recover_interrupted_handles_multifile_torrent_directory(self) -> None:
        """Startup recovery must recover 'extracting' multi-file torrent directories to 'completed', not 'paused'."""
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp) / "MultiFileRelease"
            tdir.mkdir()
            db_path = Path(tmp) / "rec.db"
            db1 = Database(db_path)
            try:
                it = DownloadItem(
                    url="magnet:?xt=urn:btih:" + "2" * 40,
                    filename="MultiFileRelease",
                    save_dir=tmp,
                    engine="torrent",
                    status="extracting",
                )
                db1.upsert_download(it)
            finally:
                db1.close()

            db2 = Database(db_path)
            try:
                reloaded = db2.get_all_downloads()[0]
                self.assertEqual(reloaded.status, "completed")
                self.assertIn("interrupted", reloaded.error.lower())
            finally:
                db2.close()

    def test_mega_encryption_check_does_not_lock_out_on_none_result(self) -> None:
        """_download_mega must retry detect_archive_encryption until a non-None result or 8KiB arrives."""
        with managed_download_manager() as (tmp, _db, _cfg, mgr):
            it = DownloadItem(
                url="https://mega.nz/file/abc#key",
                resolved_url="https://gfs.mega.example/dl/1",
                filename="vault.7z",
                save_dir=str(tmp),
                engine="mega",
            )
            with mgr._lock:
                mgr._items[it.id] = it
            calls: list[int] = []

            def fake_stream(_orig: str, _res: str, part_path: Path, **kw: Any) -> None:
                on_chunk = kw["on_chunk"]
                part_path.write_bytes(b"7z\xbc\xaf\x27\x1c" + b"\x00" * 100)
                on_chunk(106, 5000)
                part_path.write_bytes(b"7z\xbc\xaf\x27\x1c" + b"\x00" * 9000)
                on_chunk(9006, 9006)

            def fake_check(_did: str, head: bytes, **_kw: Any) -> bool | None:
                calls.append(len(head))
                return None if len(head) < 8192 else True

            with (
                patch("aether_dl.downloader.stream_mega_file", side_effect=fake_stream),
                patch.object(mgr, "_check_incoming_archive_bytes", side_effect=fake_check),
            ):
                mgr._download_mega(it.id, threading.Event(), threading.Event())
            self.assertEqual(len(calls), 2)
            self.assertEqual(calls[1], 8192)


if __name__ == "__main__":
    unittest.main()
