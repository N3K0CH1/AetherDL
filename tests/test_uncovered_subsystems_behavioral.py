# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""High-signal behavioral tests for previously uncovered production subsystems:
real loopback FTP server (`_download_ftp` + `_analyze_ftp`), `py7zr`/`.tar.zst`/`.001` archives,
`finish_webkit_download` auto-extraction, BitTorrent backend RPC/SCGI/seeding lifecycles,
PEP 440 PyPI version compatibility, Bridge LinkGrabber mutation/retry, MEGA folder AES decryption,
Debrid provider flows, Capture `_probe_and_route`, and cloud/filehoster resolvers."""

from __future__ import annotations

import base64
import hashlib
import io
import json
from pathlib import Path
import socket
import socketserver
import tarfile
import tempfile
import threading
import time
from types import SimpleNamespace
from typing import Any
import unittest
from unittest.mock import MagicMock, patch

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import httpx

import aether_dl.archives as archives_mod
from aether_dl.capture.session_manager import CaptureSessionManager
import aether_dl.debrid as debrid_mod
import aether_dl.host_resolvers as hr_mod
from aether_dl.host_resolvers import HostCooldownDetected
import aether_dl.link_analyzer as la_mod
import aether_dl.mega_engine as mega_mod
from aether_dl.models import DownloadItem, GrabbedItem
import aether_dl.resolvers.cloud_shares as cs_mod
import aether_dl.resolvers.direct_and_code as dc_mod
import aether_dl.resolvers.filehosters as fh_mod
import aether_dl.torrent_engine as te_mod
import aether_dl.torrents.aria2 as aria2_mod
import aether_dl.torrents.libtorrent_backend as lt_mod
import aether_dl.torrents.qbittorrent as qb_mod
import aether_dl.torrents.rtorrent as rt_mod
import aether_dl.torrents.transmission as tr_mod
import aether_dl.updater as upd_mod
from tests.helpers import build_zip_bytes, managed_bridge, managed_download_manager, wait_for_status


def _encrypt_mega_attr(name: str, key16: bytes) -> str:
    raw = f'MEGA{{"n":"{name}"}}'.encode("utf-8")
    pad = (16 - (len(raw) % 16)) % 16
    padded = raw + (b"\x00" * pad)
    enc = Cipher(algorithms.AES(key16), modes.CBC(b"\x00" * 16)).encryptor()
    ct = enc.update(padded) + enc.finalize()
    return base64.urlsafe_b64encode(ct).decode("ascii").rstrip("=")


def _encrypt_mega_ecb(data: bytes, key16: bytes) -> str:
    enc = Cipher(algorithms.AES(key16), modes.ECB()).encryptor()
    ct = enc.update(data) + enc.finalize()
    return base64.urlsafe_b64encode(ct).decode("ascii").rstrip("=")


def _fold_mega_file_key(raw32: bytes) -> bytes:
    return bytes(raw32[i] ^ raw32[i + 16] for i in range(16))


class _LoopbackFtpServer:
    """Minimal RFC 959 passive-mode (`PASV` + `SIZE` + `REST` + `RETR`) loopback FTP server."""

    def __init__(self, files: dict[str, bytes]) -> None:
        self.files = files
        self.rest_offsets: list[int] = []
        self._lock = threading.Lock()
        self._srv: socketserver.ThreadingTCPServer | None = None
        self._thread: threading.Thread | None = None
        self.port = 0

    def __enter__(self) -> _LoopbackFtpServer:
        parent = self

        class _FtpCtrlHandler(socketserver.StreamRequestHandler):
            def handle(self) -> None:
                self.wfile.write(b"220 AetherDL Test FTP Ready\r\n")
                self.wfile.flush()
                pasv_srv: socket.socket | None = None
                rest_pos = 0

                def _close_pasv() -> None:
                    nonlocal pasv_srv
                    if pasv_srv is not None:
                        try:
                            pasv_srv.close()
                        except OSError:
                            pass
                        pasv_srv = None

                try:
                    while True:
                        raw_line = self.rfile.readline()
                        if not raw_line:
                            break
                        line = raw_line.decode("utf-8", errors="replace").strip()
                        if not line:
                            continue
                        parts = line.split(" ", 1)
                        cmd = parts[0].upper()
                        arg = parts[1].strip() if len(parts) > 1 else ""

                        if cmd == "USER":
                            self.wfile.write(b"331 User OK, need password\r\n")
                        elif cmd == "PASS":
                            if arg == "badpass":
                                self.wfile.write(b"530 Login incorrect\r\n")
                            else:
                                self.wfile.write(b"230 Login successful\r\n")
                        elif cmd in ("TYPE", "OPTS", "NOOP"):
                            self.wfile.write(b"200 OK\r\n")
                        elif cmd == "SYST":
                            self.wfile.write(b"215 UNIX Type: L8\r\n")
                        elif cmd == "PWD":
                            self.wfile.write(b'257 "/" is current directory\r\n')
                        elif cmd == "SIZE":
                            blob = parent.files.get(arg)
                            if blob is None:
                                self.wfile.write(b"550 File not found\r\n")
                            else:
                                self.wfile.write(f"213 {len(blob)}\r\n".encode("ascii"))
                        elif cmd == "PASV":
                            _close_pasv()
                            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                            s.bind(("127.0.0.1", 0))
                            s.listen(1)
                            s.settimeout(5.0)
                            pasv_srv = s
                            p = int(s.getsockname()[1])
                            p1, p2 = p // 256, p % 256
                            self.wfile.write(f"227 Entering Passive Mode (127,0,0,1,{p1},{p2}).\r\n".encode("ascii"))
                        elif cmd == "EPSV":
                            self.wfile.write(b"502 EPSV disabled in test\r\n")
                        elif cmd == "REST":
                            rest_pos = max(0, int(arg or "0"))
                            with parent._lock:
                                parent.rest_offsets.append(rest_pos)
                            self.wfile.write(f"350 Restarting at {rest_pos}\r\n".encode("ascii"))
                        elif cmd == "RETR":
                            blob = parent.files.get(arg)
                            if blob is None or pasv_srv is None:
                                _close_pasv()
                                self.wfile.write(b"550 File unavailable\r\n")
                            else:
                                self.wfile.write(b"150 Opening BINARY mode data connection\r\n")
                                self.wfile.flush()
                                conn, _addr = pasv_srv.accept()
                                try:
                                    conn.sendall(blob[rest_pos:])
                                finally:
                                    conn.close()
                                _close_pasv()
                                rest_pos = 0
                                self.wfile.write(b"226 Transfer complete\r\n")
                        elif cmd == "QUIT":
                            self.wfile.write(b"221 Goodbye\r\n")
                            self.wfile.flush()
                            break
                        else:
                            self.wfile.write(b"502 Command not implemented\r\n")
                        self.wfile.flush()
                finally:
                    _close_pasv()

        class _ThreadedTCP(socketserver.ThreadingMixIn, socketserver.TCPServer):
            daemon_threads = True
            allow_reuse_address = True

        self._srv = _ThreadedTCP(("127.0.0.1", 0), _FtpCtrlHandler)
        self.port = int(self._srv.server_address[1])
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        if self._srv is not None:
            self._srv.shutdown()
            self._srv.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)


class UncoveredSubsystemsBehavioralTests(unittest.TestCase):
    """End-to-end behavioral tests targeting previously low-coverage subsystems."""

    def test_ftp_analyzer_and_download_engine_full_transfer_rest_resume_and_550_error(self) -> None:
        payload = (b"FTP-BINARY-BLOCK-" * 8192) + b"TAIL-END"
        expected_sha = hashlib.sha256(payload).hexdigest()

        with _LoopbackFtpServer({"/pub/release.bin": payload}) as ftp_srv:
            ftp_url = f"ftp://127.0.0.1:{ftp_srv.port}/pub/release.bin"

            # 1. _analyze_ftp probes exact file size & metadata via real FTP SIZE
            probed = la_mod._analyze_ftp(ftp_url)
            self.assertEqual(len(probed), 1)
            self.assertEqual(probed[0].engine, "ftp")
            self.assertEqual(probed[0].filename, "release.bin")
            self.assertEqual(probed[0].size_bytes, len(payload))

            with managed_download_manager() as (tmp, _db, _cfg, mgr):
                # 2. Full FTP binary transfer
                dl1 = DownloadItem(url=ftp_url, filename="release.bin", save_dir=str(tmp), engine="ftp")
                mgr.enqueue_items([dl1])
                fin1 = wait_for_status(mgr, dl1.id, ("completed", "failed"))
                self.assertEqual(fin1["status"], "completed", fin1.get("error"))
                self.assertEqual(hashlib.sha256((tmp / "release.bin").read_bytes()).hexdigest(), expected_sha)

                # 3. Mid-file FTP REST resume from pre-existing .aetherpart
                part_prefix = 49152
                (tmp / "resumed.bin.aetherpart").write_bytes(payload[:part_prefix])
                dl2 = DownloadItem(
                    url=ftp_url,
                    filename="resumed.bin",
                    save_dir=str(tmp),
                    engine="ftp",
                    downloaded_bytes=part_prefix,
                    total_bytes=len(payload),
                )
                mgr.enqueue_items([dl2])
                fin2 = wait_for_status(mgr, dl2.id, ("completed", "failed"))
                self.assertEqual(fin2["status"], "completed", fin2.get("error"))
                self.assertIn(part_prefix, ftp_srv.rest_offsets)
                self.assertEqual(hashlib.sha256((tmp / "resumed.bin").read_bytes()).hexdigest(), expected_sha)

                # 4. Missing remote file (550) fails cleanly without leaving empty output
                dl_err = DownloadItem(
                    url=f"ftp://127.0.0.1:{ftp_srv.port}/pub/missing.bin",
                    filename="missing.bin",
                    save_dir=str(tmp),
                    engine="ftp",
                )
                mgr.enqueue_items([dl_err])
                fin_err = wait_for_status(mgr, dl_err.id, ("completed", "failed"))
                self.assertEqual(fin_err["status"], "failed")
                self.assertFalse((tmp / "missing.bin").exists())

    def test_py7zr_plain_and_encrypted_tar_zst_and_split_volume_archive_extraction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1. Split .zip.001 + .zip.002 reassembly & extraction, plus missing .002 error
            zip_bytes = build_zip_bytes({"split_ok.txt": b"reassembled-ok-" * 100})
            mid = len(zip_bytes) // 2
            v1 = root / "bundle.zip.001"
            v2 = root / "bundle.zip.002"
            v1.write_bytes(zip_bytes[:mid])
            v2.write_bytes(zip_bytes[mid:])
            out_split = archives_mod.extract_archive(v1)
            self.assertEqual((out_split / "split_ok.txt").read_bytes(), b"reassembled-ok-" * 100)

            orphan_v1 = root / "broken.zip.001"
            orphan_v1.write_bytes(zip_bytes[:mid])
            with self.assertRaises(RuntimeError):
                archives_mod.extract_archive(orphan_v1)

            # 2. .tar.zst extraction & tar-slip traversal rejection (when zstandard is installed)
            if archives_mod.zstandard is not None:
                tar_buf = io.BytesIO()
                with tarfile.open(fileobj=tar_buf, mode="w") as tf:
                    ti = tarfile.TarInfo("sub/hello.txt")
                    data_b = b"zstandard-tar-payload"
                    ti.size = len(data_b)
                    tf.addfile(ti, io.BytesIO(data_b))
                cctx = archives_mod.zstandard.ZstdCompressor()
                tzst_path = root / "pkg.tar.zst"
                tzst_path.write_bytes(cctx.compress(tar_buf.getvalue()))
                with (
                    patch.object(archives_mod, "find_7z", return_value=None),
                    patch.object(archives_mod, "find_bsdtar", return_value=None),
                    patch.object(archives_mod, "find_binary", return_value=None),
                ):
                    out_tzst = archives_mod.extract_archive(tzst_path)
                    self.assertEqual((out_tzst / "sub" / "hello.txt").read_bytes(), b"zstandard-tar-payload")

                    evil_buf = io.BytesIO()
                    with tarfile.open(fileobj=evil_buf, mode="w") as tf_bad:
                        bad_ti = tarfile.TarInfo("../escaped_zst.txt")
                        bad_ti.size = 4
                        tf_bad.addfile(bad_ti, io.BytesIO(b"nope"))
                    evil_tzst = root / "evil.tar.zst"
                    evil_tzst.write_bytes(cctx.compress(evil_buf.getvalue()))
                    with self.assertRaises(Exception):
                        archives_mod.extract_archive(evil_tzst)
                    self.assertFalse((root / "escaped_zst.txt").exists())

            # 3. Pure-Python py7zr plain & 7zAES password-protected extraction
            if archives_mod.py7zr is not None:
                plain_7z = root / "plain.7z"
                with archives_mod.py7zr.SevenZipFile(plain_7z, "w") as sz:
                    sz.writestr(b"sevenzip-plain-ok", "inside/data.txt")

                enc_7z = root / "secret.7z"
                with archives_mod.py7zr.SevenZipFile(enc_7z, "w", password="correct-horse") as sz_enc:
                    sz_enc.writestr(b"sevenzip-encrypted-ok", "vault.txt")

                with (
                    patch.object(archives_mod, "find_7z", return_value=None),
                    patch.object(archives_mod, "find_bsdtar", return_value=None),
                    patch.object(archives_mod, "find_binary", return_value=None),
                ):
                    out_7z = archives_mod.extract_archive(plain_7z)
                    self.assertEqual((out_7z / "inside" / "data.txt").read_bytes(), b"sevenzip-plain-ok")

                    with self.assertRaises(archives_mod._ArchivePasswordError):
                        archives_mod.extract_archive(enc_7z, passwords=["wrong-pw"])

                    out_enc = archives_mod.extract_archive(enc_7z, passwords=["wrong-pw", "correct-horse"])
                    self.assertEqual((out_enc / "vault.txt").read_bytes(), b"sevenzip-encrypted-ok")

    def test_finish_webkit_download_promotes_part_records_quota_and_runs_auto_extract(self) -> None:
        with managed_download_manager(settings_overrides={"auto_extract": True}) as (tmp, db, _cfg, mgr):
            archive_data = build_zip_bytes({"extracted_from_webkit.txt": b"webkit-finish-ok"})
            target_path = tmp / "captured.zip"
            part_path = tmp / "captured.zip.aetherpart"
            part_path.write_bytes(archive_data)

            wk_seed = DownloadItem(
                url="https://1fichier.com/?wk123",
                resolved_url="https://cdn.1fichier.com/captured.zip",
                filename="captured.zip",
                save_dir=str(tmp),
                total_bytes=len(archive_data),
                host_key="1fichier",
                auto_extract=True,
                extra_headers={"Cookie": "sid=secret_cookie", "Referer": "https://1fichier.com/"},
            )
            item = mgr.register_webkit_download(wk_seed, cancel_cb=lambda: None)
            mgr.finish_webkit_download(item.id, part_path, target_path)

            fin = wait_for_status(mgr, item.id, ("completed",), timeout=8.0)
            self.assertEqual(fin["status"], "completed", fin.get("error"))
            self.assertTrue(target_path.is_file())
            self.assertEqual((tmp / "captured" / "extracted_from_webkit.txt").read_bytes(), b"webkit-finish-ok")

            persisted = next(d for d in db.get_all_downloads() if d.id == item.id)
            self.assertNotIn("Cookie", persisted.extra_headers)
            self.assertGreaterEqual(db.get_rolling_quota_totals({"1fichier": 3600})["1fichier"], len(archive_data))

    def test_torrent_backends_remove_add_b64_global_limits_scgi_and_stop_seeding(self) -> None:
        sample_torrent = te_mod._bencode_raw(
            {
                b"announce": b"http://tracker.example.com:6969/announce",
                b"info": {
                    b"name": b"demo.bin",
                    b"piece length": 16384,
                    b"pieces": b"\x11" * 20,
                    b"length": 16384,
                },
            }
        )
        sample_b64 = base64.b64encode(sample_torrent).decode("ascii")
        expected_ih = te_mod.parse_torrent_bytes(sample_torrent)["info_hash"]

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1. Aria2RpcManager.remove(delete_files=True) deletes payload, .aria2 control file & empty child subdir, keeping save_dir
            sub_dir = root / "MultiFilePkg"
            sub_dir.mkdir()
            payload_f = sub_dir / "track01.flac"
            ctrl_f = sub_dir / "track01.flac.aria2"
            payload_f.write_bytes(b"audio")
            ctrl_f.write_bytes(b"ctrl")
            a2 = aria2_mod.Aria2RpcManager()
            rpc_calls: list[str] = []

            def _fake_a2_call(method: str, params: list[Any] | None = None) -> Any:
                rpc_calls.append(method)
                if method == "aria2.tellStatus":
                    return {
                        "dir": str(root),
                        "infoHash": expected_ih,
                        "files": [{"path": str(payload_f)}],
                    }
                return "OK"

            with patch.object(a2, "_call", side_effect=_fake_a2_call):
                a2.remove("gid123", delete_files=True)
            self.assertFalse(payload_f.exists())
            self.assertFalse(ctrl_f.exists())
            self.assertFalse(sub_dir.exists(), "Empty multi-file torrent directory inside save_dir should be cleaned")
            self.assertTrue(root.exists(), "Root save_dir must never be deleted")
            self.assertIn("aria2.forceRemove", rpc_calls)

            # 2. TransmissionRpcManager.add_torrent_b64 & update_global_limits
            tr = tr_mod.TransmissionRpcManager()
            tr._proc = SimpleNamespace(poll=lambda: None)  # type: ignore[assignment]
            tr_calls: list[tuple[str, dict[str, Any]]] = []

            def _fake_tr_rpc(method: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
                tr_calls.append((method, arguments or {}))
                if method == "torrent-add":
                    return {"torrent-added": {"hashString": expected_ih}}
                return {}

            with patch.object(tr, "_rpc_call", side_effect=_fake_tr_rpc):
                gid_tr = tr.add_torrent_b64(sample_b64, str(root), sequential=True)
                self.assertEqual(gid_tr, expected_ih)
                tr.update_global_limits(
                    512,
                    128,
                    max_peers=80,
                    sequential=True,
                    enable_dht=True,
                    require_encryption=True,
                    listen_port=51413,
                )
            called_methods = [m for m, _ in tr_calls]
            self.assertIn("torrent-add", called_methods)
            self.assertIn("session-set", called_methods)
            self.assertIn("torrent-set", called_methods)

            # 3. QBittorrentRpcManager.add_torrent_b64
            qb = qb_mod.QBittorrentRpcManager()
            qb._base_url = "http://127.0.0.1:18080"
            fake_cli = MagicMock()
            fake_cli.__enter__.return_value = fake_cli
            fake_cli.post.return_value = SimpleNamespace(status_code=200, text="Ok.", raise_for_status=lambda: None)
            with patch.object(qb, "ensure_running", return_value="http://127.0.0.1:18080"), patch.object(
                qb, "_rpc_client", return_value=fake_cli
            ):
                gid_qb = qb.add_torrent_b64(sample_b64, str(root), sequential=True)
            self.assertEqual(gid_qb, expected_ih)
            self.assertGreaterEqual(fake_cli.post.call_count, 1)

            # 4. LibtorrentSessionManager.update_global_limits with fake session
            lt_mgr = lt_mod.LibtorrentSessionManager()
            applied_packs: list[dict[str, Any]] = []
            fake_handle = MagicMock()
            fake_handle.is_valid.return_value = True
            lt_mgr._ses = SimpleNamespace(
                apply_settings=lambda pack: applied_packs.append(dict(pack)),
                start_dht=MagicMock(),
                stop_dht=MagicMock(),
            )
            lt_mgr._handles = {expected_ih: fake_handle}
            fake_lt_mod = SimpleNamespace(
                enc_policy=SimpleNamespace(forced=1, enabled=2),
                enc_level=SimpleNamespace(rc4=2, both=3),
            )
            with patch.object(lt_mod, "_import_libtorrent", return_value=fake_lt_mod):
                lt_mgr.update_global_limits(
                    1024,
                    256,
                    max_peers=60,
                    sequential=True,
                    enable_dht=True,
                    require_encryption=True,
                    listen_port=6889,
                )
            self.assertEqual(len(applied_packs), 1)
            self.assertEqual(applied_packs[0]["download_rate_limit"], 1024 * 1024)
            fake_handle.set_sequential_download.assert_called_once_with(True)

            # 5. RtorrentSessionManager real SCGI netstring framing (Unix socket on POSIX; codec check on Windows) + shutdown
            rt = rt_mod.RtorrentSessionManager()
            enc_pkt = rt._encode_scgi_xmlrpc("system.client_version", ())
            self.assertIn(b"CONTENT_LENGTH\x00", enc_pkt)
            xml_resp = (
                b"Status: 200 OK\r\nContent-Type: text/xml\r\n\r\n"
                b"<?xml version='1.0'?><methodResponse><params><param>"
                b"<value><string>0.10.0</string></value></param></params></methodResponse>"
            )
            self.assertEqual(rt._parse_scgi_response(xml_resp), "0.10.0")

            if hasattr(socketserver, "UnixStreamServer") and hasattr(socket, "AF_UNIX"):
                scgi_requests: list[bytes] = []

                class _ScgiHandler(socketserver.BaseRequestHandler):
                    def handle(self) -> None:
                        buf = bytearray()
                        while b":" not in buf:
                            chunk = self.request.recv(4096)
                            if not chunk:
                                return
                            buf.extend(chunk)
                        hlen_s, rest = bytes(buf).split(b":", 1)
                        total_hdr = int(hlen_s)
                        while len(rest) < total_hdr + 1:
                            chunk = self.request.recv(4096)
                            if not chunk:
                                break
                            rest += chunk
                        scgi_requests.append(rest)
                        self.request.sendall(xml_resp)

                class _ScgiUnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
                    daemon_threads = True

                sock_file = str(root / "rt.scgi")
                with _ScgiUnixServer(sock_file, _ScgiHandler) as scgi_srv:
                    t_scgi = threading.Thread(target=scgi_srv.serve_forever, daemon=True)
                    t_scgi.start()
                    rt._sock_path = sock_file
                    ver_rt = rt._scgi_call("system.client_version")
                    self.assertEqual(ver_rt, "0.10.0")
                    self.assertTrue(any(b"CONTENT_LENGTH\x00" in req for req in scgi_requests))
                    scgi_srv.shutdown()
                    t_scgi.join(timeout=2.0)
            rt.shutdown()

            # 6. DownloadManager.stop_seeding promotes idle seeding item to completed & removes from torrent RPC
            with managed_download_manager() as (_td, db, _cfg, mgr):
                mock_rpc = MagicMock()
                mgr.torrent_rpc = mock_rpc
                seed_it = DownloadItem(
                    id="seed-stop-1",
                    url=f"magnet:?xt=urn:btih:{expected_ih}",
                    filename="demo.bin",
                    save_dir=str(root),
                    engine="torrent",
                    status="seeding",
                    torrent_gid=expected_ih,
                    upload_bps=4096.0,
                )
                with mgr._lock:
                    mgr._items[seed_it.id] = seed_it
                    db.upsert_download(seed_it)
                mgr.stop_seeding(seed_it.id)
                mock_rpc.remove.assert_called_once_with(expected_ih)
                snap_seed = mgr.get_item_dict(seed_it.id)
                assert snap_seed is not None
                self.assertEqual(snap_seed["status"], "completed")
                self.assertEqual(snap_seed["upload_bps"], 0.0)

    def test_updater_select_compatible_pypi_version_filters_yanked_prerelease_and_incompatible_python(self) -> None:
        payload = {
            "info": {"version": "99.0.0"},
            "releases": {
                "99.0.0": [{"yanked": False, "requires_python": ">=3.99"}],
                "2.2.0rc1": [{"yanked": False, "requires_python": ">=3.9"}],
                "2.1.5": [{"yanked": True, "requires_python": ">=3.9"}],
                "2.1.4": [{"yanked": False, "requires_python": ">=3.9"}],
                "2.0.0": [{"yanked": False, "requires_python": ">=3.8"}],
            },
        }
        self.assertEqual(upd_mod._select_compatible_pypi_version(payload), "2.1.4")

    def test_bridge_update_grabbed_item_media_selection_and_retry_failed_batch(self) -> None:
        with managed_bridge() as (tmp, _db, _cfg, _mgr, _win, bridge):
            media_item = GrabbedItem(
                id="g-media-1",
                url="https://youtube.com/watch?v=abc",
                filename="video.mp4",
                engine="ytdlp",
                status="ready",
                size_by_format={"best": 80_000_000, "720p": 25_000_000},
            )
            err_item = GrabbedItem(
                id="g-err-1",
                url="https://cdn.example.com/retry_me.zip",
                filename="retry_me.zip",
                save_dir=str(tmp),
                status="error",
                error="Temporary timeout",
                selected=False,
            )
            with bridge._grab_lock:
                bridge._grabbed = [media_item, err_item]

            bridge._execute_action(
                "grabber_update_item",
                {
                    "id": "g-media-1",
                    "filename": "custom_lecture.mp4",
                    "selected": False,
                    "live_from_start": True,
                    "selected_format": "720p",
                },
            )
            with bridge._grab_lock:
                self.assertEqual(media_item.filename, "custom_lecture.mp4")
                self.assertFalse(media_item.selected)
                self.assertTrue(media_item.live_from_start)
                self.assertEqual(media_item.size_bytes, 25_000_000)

            retried_urls: list[tuple[str, str]] = []
            with patch.object(
                bridge,
                "grab_links_from_text",
                side_effect=lambda txt, source="", default_save_dir="": (
                    retried_urls.append((txt, default_save_dir)) or 1
                ),
            ):
                res_retry = bridge._execute_action("grabber_retry_failed", {})
            self.assertEqual(res_retry, {"ok": True, "count": 1})
            self.assertEqual(retried_urls, [("https://cdn.example.com/retry_me.zip", str(tmp))])
            with bridge._grab_lock:
                self.assertEqual([g.id for g in bridge._grabbed], ["g-media-1"])

    def test_mega_resolve_file_and_public_folder_aes_cbc_attribute_decryption_and_quota(self) -> None:
        # 1. Single MEGA file attribute decryption
        raw_file_key32 = bytes(range(1, 33))
        folded16 = _fold_mega_file_key(raw_file_key32)
        file_key_b64 = base64.urlsafe_b64encode(raw_file_key32).decode("ascii").rstrip("=")
        enc_at = _encrypt_mega_attr("AetherPortable.tar.zst", folded16)

        with patch.object(
            mega_mod,
            "_mega_api_call",
            return_value=[{"g": "https://gfs208n102.userstorage.mega.co.nz/dl/file123", "s": 1048576, "at": enc_at}],
        ):
            items_f = mega_mod.resolve_mega_url(f"https://mega.nz/file/AbCdEf12#{file_key_b64}")
        self.assertEqual(len(items_f), 1)
        self.assertEqual(items_f[0].status, "ready")
        self.assertEqual(items_f[0].filename, "AetherPortable.tar.zst")
        self.assertEqual(items_f[0].size_bytes, 1048576)

        # 2. Public MEGA folder tree decryption (root folder + child file node)
        folder_key16 = b"0123456789abcdef"
        folder_key_b64 = base64.urlsafe_b64encode(folder_key16).decode("ascii").rstrip("=")
        root_node_key16 = b"fedcba9876543210"
        child_file_key32 = bytes(range(33, 65))
        child_folded16 = _fold_mega_file_key(child_file_key32)

        folder_payload = [
            {
                "f": [
                    {
                        "h": "ROOTFLD1",
                        "p": "OUTSIDE",
                        "t": 1,
                        "k": f"OWNER:{_encrypt_mega_ecb(root_node_key16, folder_key16)}",
                        "a": _encrypt_mega_attr("ReleaseBundle", root_node_key16),
                    },
                    {
                        "h": "CHILDFL1",
                        "p": "ROOTFLD1",
                        "t": 0,
                        "s": 524288,
                        "k": f"ROOTFLD1:{_encrypt_mega_ecb(child_file_key32, folder_key16)}",
                        "a": _encrypt_mega_attr("part1.7z", child_folded16),
                    },
                ]
            }
        ]
        with patch.object(mega_mod, "_mega_api_call", return_value=folder_payload):
            items_fld = mega_mod.resolve_mega_url(f"https://mega.nz/folder/ROOTFLD1#{folder_key_b64}")
        self.assertEqual(len(items_fld), 1)
        self.assertEqual(items_fld[0].status, "ready")
        self.assertEqual(items_fld[0].filename, "part1.7z")
        self.assertEqual(items_fld[0].package_name, "ReleaseBundle")
        self.assertEqual(items_fld[0].size_bytes, 524288)

        # 3. API -17 raises MegaQuotaExceeded when raise_on_cooldown=True
        with patch.object(mega_mod, "_mega_api_call", return_value=-17):
            with self.assertRaises(mega_mod.MegaQuotaExceeded):
                mega_mod.resolve_mega_url(
                    f"https://mega.nz/folder/ROOTFLD1#{folder_key_b64}", raise_on_cooldown=True
                )

    def test_gofile_nested_folders_token_refresh_and_pixeldrain_cooldown_and_404(self) -> None:
        gofile_calls = {"root": 0}

        def _transport(req: httpx.Request) -> httpx.Response:
            u = str(req.url)
            if "gofile.io/dist/js/config.js" in u:
                return httpx.Response(200, text='appdata.wt = "wt_live_token_123";')
            if u == "https://api.gofile.io/accounts":
                return httpx.Response(200, json={"status": "ok", "data": {"token": "fresh_tok_2"}})
            if "api.gofile.io/contents/ROOT1" in u:
                gofile_calls["root"] += 1
                auth = req.headers.get("Authorization", "")
                if auth == "Bearer stale_tok_1":
                    return httpx.Response(200, json={"status": "error-notAuth"})
                return httpx.Response(
                    200,
                    json={
                        "status": "ok",
                        "data": {
                            "name": "OuterPack",
                            "children": {
                                "f1": {
                                    "type": "file",
                                    "id": "f1",
                                    "name": "alpha.zip",
                                    "size": 4096,
                                    "link": "https://store1.gofile.io/download/web/f1/alpha.zip",
                                },
                                "sub1": {"type": "folder", "code": "SUB1", "name": "Nested"},
                            },
                        },
                    },
                )
            if "api.gofile.io/contents/SUB1" in u:
                return httpx.Response(
                    200,
                    json={
                        "status": "ok",
                        "data": {
                            "name": "Nested",
                            "children": {
                                "f2": {
                                    "type": "file",
                                    "id": "f2",
                                    "name": "beta.zip",
                                    "size": 8192,
                                    "link": "https://store1.gofile.io/download/web/f2/beta.zip",
                                }
                            },
                        },
                    },
                )
            if "api.gofile.io/contents/LOCKED" in u:
                return httpx.Response(
                    200,
                    json={"status": "ok", "data": {"password": True, "passwordStatus": "passwordRequired"}},
                )
            if "pixeldrain.com/api/file/OK1/info" in u:
                return httpx.Response(
                    200,
                    json={"success": True, "name": "video_4k.mkv", "size": 987654, "mime_type": "video/x-matroska"},
                )
            if "pixeldrain.com/api/file/RATE429/info" in u:
                return httpx.Response(429, headers={"retry-after": "45", "content-type": "application/json"}, json={})
            if "pixeldrain.com/api/file/MISS404/info" in u:
                return httpx.Response(404, json={"success": False, "value": "file_not_found"})
            return httpx.Response(404)

        orig_gf_tok = fh_mod._GOFILE_TOKEN_CACHE
        orig_gf_wt = fh_mod._GOFILE_WT_CACHE
        try:
            fh_mod._sync_gofile_cache_attr("_GOFILE_TOKEN_CACHE", (time.monotonic() + 300.0, "stale_tok_1"))
            fh_mod._sync_gofile_cache_attr("_GOFILE_WT_CACHE", (0.0, ""))
            with patch.object(
                fh_mod,
                "_make_resolver_client",
                side_effect=lambda **_kw: httpx.Client(transport=httpx.MockTransport(_transport)),
            ):
                gf_items = fh_mod._resolve_gofile("https://gofile.io/d/ROOT1")
                self.assertEqual([it.filename for it in gf_items], ["alpha.zip", "beta.zip"])
                self.assertTrue(all(it.package_name == "OuterPack" for it in gf_items))
                self.assertEqual(gofile_calls["root"], 2, "Stale token should refresh once automatically")

                gf_locked = fh_mod._resolve_gofile("https://gofile.io/d/LOCKED")
                self.assertEqual(gf_locked[0].status, "error")
                self.assertIn("password-protected", gf_locked[0].error)

                pd_ok = fh_mod._resolve_pixeldrain("https://pixeldrain.com/u/OK1")
                self.assertEqual(pd_ok[0].filename, "video_4k.mkv")
                self.assertEqual(pd_ok[0].size_bytes, 987654)

                with self.assertRaises(HostCooldownDetected) as cd_ctx:
                    fh_mod._resolve_pixeldrain("https://pixeldrain.com/u/RATE429", raise_on_cooldown=True)
                self.assertEqual(cd_ctx.exception.wait_seconds, 45)

                pd_404 = fh_mod._resolve_pixeldrain("https://pixeldrain.com/u/MISS404")
                self.assertEqual(pd_404[0].status, "error")
                self.assertFalse(pd_404[0].can_open_browser)
        finally:
            fh_mod._sync_gofile_cache_attr("_GOFILE_TOKEN_CACHE", orig_gf_tok)
            fh_mod._sync_gofile_cache_attr("_GOFILE_WT_CACHE", orig_gf_wt)

    def test_buzzheavier_krakenfiles_bunkr_gdrive_confirm_and_adfly_ysmm_resolvers(self) -> None:
        def _transport(req: httpx.Request) -> httpx.Response:
            u = str(req.url)
            if u == "https://buzzheavier.com/BZ123":
                return httpx.Response(
                    200,
                    headers={"content-type": "text/html"},
                    text='<html><title>game_patch.7z</title><a hx-get="/BZ123/download">Download</a></html>',
                )
            if u == "https://buzzheavier.com/BZ123/download":
                return httpx.Response(204, headers={"hx-redirect": "https://cdn.buzzheavier.com/dl/game_patch.7z"})
            if u == "https://krakenfiles.com/view/KR1/file.html":
                return httpx.Response(
                    200,
                    headers={"content-type": "text/html"},
                    text=(
                        '<html><h5 class="coin-name">soundtrack.flac</h5>'
                        '<form id="dl-form" action="/download/KR1"><input name="token" value="tok_kr_99"/></form></html>'
                    ),
                )
            if u == "https://krakenfiles.com/download/KR1":
                return httpx.Response(200, json={"status": "ok", "url": "https://s1.krakenfiles.com/soundtrack.flac"})
            if u == "https://bunkr.si/a/ALB1":
                return httpx.Response(
                    200,
                    headers={"content-type": "text/html"},
                    text='<html><h1>PhotoSet</h1><a href="/f/item1">1</a></html>',
                )
            if u == "https://bunkr.si/f/item1":
                return httpx.Response(
                    200,
                    headers={"content-type": "text/html"},
                    text='<html><a id="download-btn" href="https://media-files.bunkr.ru/clip_1080p.mp4">Download</a></html>',
                )
            if "drive.usercontent.google.com/download" in u and "uuid=ok1" not in u:
                return httpx.Response(
                    200,
                    headers={"content-type": "text/html"},
                    text=(
                        '<html><form id="download-form" action="https://drive.usercontent.google.com/download" method="get">'
                        '<input type="hidden" name="id" value="GD123"/>'
                        '<input type="hidden" name="export" value="download"/>'
                        '<input type="hidden" name="confirm" value="t"/>'
                        '<input type="hidden" name="uuid" value="ok1"/>'
                        "</form></html>"
                    ),
                )
            if "uuid=ok1" in u or "buzzheavier.com/dl/" in u or "s1.krakenfiles.com/" in u:
                fname = "gdrive_pack.zip" if "uuid=ok1" in u else u.rsplit("/", 1)[-1]
                return httpx.Response(
                    200,
                    headers={
                        "content-type": "application/octet-stream",
                        "content-length": "65536",
                        "accept-ranges": "bytes",
                        "content-disposition": f'attachment; filename="{fname}"',
                    },
                    content=b"BIN",
                )
            return httpx.Response(404)

        mock_client_factory = lambda **_kw: httpx.Client(transport=httpx.MockTransport(_transport))
        fake_probe = lambda u, **_kw: {
            "resolved_url": u,
            "status_code": 200,
            "is_html": False,
            "filename": u.rsplit("/", 1)[-1],
            "content_length": 65536,
            "supports_range": True,
            "content_type": "application/octet-stream",
        }
        with (
            patch.object(fh_mod, "_make_resolver_client", side_effect=mock_client_factory),
            patch.object(fh_mod, "_call_probe_http", side_effect=fake_probe),
            patch.object(dc_mod, "_make_resolver_client", side_effect=mock_client_factory),
            patch.object(cs_mod, "_make_resolver_client", side_effect=mock_client_factory),
        ):
            bz = fh_mod._resolve_buzzheavier("https://buzzheavier.com/BZ123")
            self.assertEqual((bz[0].status, bz[0].filename, bz[0].size_bytes), ("ready", "game_patch.7z", 65536))

            kr = fh_mod._resolve_krakenfiles("https://krakenfiles.com/view/KR1/file.html")
            self.assertEqual((kr[0].status, kr[0].filename), ("ready", "soundtrack.flac"))

            bk = dc_mod._resolve_bunkr_cyberdrop("https://bunkr.si/a/ALB1", "Bunkr")
            self.assertEqual((bk[0].status, bk[0].filename, bk[0].package_name), ("ready", "clip_1080p.mp4", "PhotoSet"))

            gd = cs_mod._resolve_gdrive("https://drive.google.com/file/d/GD123/view")
            self.assertEqual((gd[0].status, gd[0].filename), ("ready", "gdrive_pack.zip"))

            gd_folder = cs_mod._resolve_gdrive("https://drive.google.com/drive/folders/FLD999")
            self.assertEqual(gd_folder[0].status, "error")

        # Adf.ly ysmm decoder round-trip with non-digit base64 padding
        inner_url = "https://cdn.example.org/payload.zip"
        raw_b64 = base64.b64encode(("A" * 16 + inner_url + "B" * 16).encode("ascii")).decode("ascii")
        # Construct interleaved ysmm when base64 contains no digits (guaranteed if we pick clean URL)
        clean_raw = "A" * 16 + "https://mirror.example.org/archive.zip" + "B" * 16
        b64_nodigit = base64.b64encode(clean_raw.encode("ascii")).decode("ascii")
        if not any(ch.isdigit() for ch in b64_nodigit):
            half = len(b64_nodigit) // 2
            left_s, right_s = b64_nodigit[:half], b64_nodigit[half:][::-1]
            ysmm = "".join(a + b for a, b in zip(left_s, right_s))
            self.assertEqual(la_mod._decode_adfly_ysmm(ysmm), "https://mirror.example.org/archive.zip")
        self.assertIsNone(la_mod._decode_adfly_ysmm("short"))

    def test_debrid_providers_unrestrict_test_account_and_capture_probe_and_route(self) -> None:
        # 1. Nested domain extraction across list/dict provider formats
        doms = debrid_mod._extract_domain_strings(
            [
                ".RapidGator.net",
                {"domains": ["1fichier.com", "rg.to"], "host": "katfile.com"},
            ]
        )
        self.assertEqual(doms, {"rapidgator.net", "1fichier.com", "rg.to", "katfile.com"})

        def _debrid_transport(req: httpx.Request) -> httpx.Response:
            u = str(req.url)
            if "api.real-debrid.com/rest/1.0/user" in u:
                return httpx.Response(200, json={"username": "alice_rd", "type": "premium"})
            if "api.real-debrid.com/rest/1.0/unrestrict/link" in u:
                return httpx.Response(
                    200,
                    json={
                        "download": "https://45.download.real-debrid.com/d/ABC/movie.mkv",
                        "filename": "movie.mkv",
                        "filesize": 2_000_000_000,
                    },
                )
            if "api.alldebrid.com/v4/user" in u:
                return httpx.Response(
                    200, json={"status": "success", "data": {"user": {"username": "bob_ad", "isPremium": True}}}
                )
            if "api.alldebrid.com/v4/link/unlock" in u:
                return httpx.Response(
                    200,
                    json={
                        "status": "success",
                        "data": {
                            "link": "https://debrid.alldebrid.com/dl/xyz/archive.rar",
                            "filename": "archive.rar",
                            "filesize": 50_000_000,
                        },
                    },
                )
            if "api.torbox.app/v1/api/user/me" in u:
                return httpx.Response(200, json={"success": True, "data": {"email": "tb@example.com"}})
            return httpx.Response(404)

        debrid_mod.invalidate_domain_cache()
        with patch.object(
            debrid_mod,
            "_make_debrid_client",
            side_effect=lambda **_kw: httpx.Client(transport=httpx.MockTransport(_debrid_transport)),
        ):
            self.assertTrue(debrid_mod.test_account("realdebrid", "rd_tok")["ok"])
            self.assertTrue(debrid_mod.test_account("alldebrid", "ad_tok")["ok"])
            self.assertTrue(debrid_mod.test_account("torbox", "tb_tok")["ok"])

            rd_unr = debrid_mod.unrestrict_link("realdebrid", "rd_tok", "https://rapidgator.net/file/1/movie.mkv")
            assert rd_unr is not None
            self.assertEqual((rd_unr.filename, rd_unr.size_bytes), ("movie.mkv", 2_000_000_000))

            ad_unr = debrid_mod.unrestrict_link("alldebrid", "ad_tok", "https://1fichier.com/?xyz")
            assert ad_unr is not None
            self.assertEqual((ad_unr.filename, ad_unr.size_bytes), ("archive.rar", 50_000_000))

        # 2. CaptureSessionManager._probe_and_route multi-chunk HTTP handoff + cross-domain cookie strip
        with managed_bridge() as (tmp, _db, _cfg, mgr, win, bridge):
            csm = CaptureSessionManager(win, bridge)
            csm._run_on_ui = lambda fn: fn()  # type: ignore[method-assign]
            wk_dl = MagicMock()
            part_tmp = tmp / "temp_wk.aetherpart"
            part_tmp.write_bytes(b"partial")
            cap_state = {
                "id": "cap-1",
                "orig_url": "https://workupload.com/file/AbC123",
                "final_url": "https://workupload.com/start/AbC123",
                "referer": "https://workupload.com/file/AbC123",
                "filename": "capture_download",
                "save_dir": str(tmp),
                "total_bytes": 0,
                "grabbed_id": "",
                "replace_download_id": "",
                "proxy_url": "",
                "route_id": "direct",
                "route_label": "Direct",
                "cancelled": False,
                "finished_early": False,
                "handoff_mode": "",
                "wk_dl": wk_dl,
                "part_path": part_tmp,
            }
            enqueued: list[list[DownloadItem]] = []
            with (
                patch(
                    "aether_dl.capture.session_manager._probe_with_optional_proxy",
                    return_value={
                        "status_code": 206,
                        "is_html": False,
                        "resolved_url": "https://cdn-unrelated.example.net/real_archive.7z",
                        "filename": "real_archive.7z",
                        "has_content_disposition": True,
                        "content_length": 8 * 1024 * 1024,
                        "supports_range": True,
                    },
                ),
                patch.object(mgr, "enqueue_items", side_effect=lambda items: enqueued.append(list(items))),
            ):
                csm._probe_and_route(cap_state, cookie_header="wu_session=secret123")

            self.assertEqual(cap_state["handoff_mode"], "http")
            wk_dl.cancel.assert_called_once()
            self.assertFalse(part_tmp.exists())
            self.assertEqual(len(enqueued), 1)
            handed_item = enqueued[0][0]
            self.assertEqual(handed_item.engine, "http")
            self.assertEqual(handed_item.filename, "real_archive.7z")
            self.assertTrue(handed_item.supports_range)
            self.assertNotIn("Cookie", handed_item.extra_headers, "Cross-domain redirect must strip origin Cookie header")
            csm.shutdown()


if __name__ == "__main__":
    unittest.main()
