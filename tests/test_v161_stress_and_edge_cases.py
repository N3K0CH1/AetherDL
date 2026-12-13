# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Stress, race, failure-injection and state-machine tests for the download engine core.

Covers: LocalSocksHttpRelay protocol hygiene + half-close draining, MEGA parallel AES-CTR crash-safe
prefix truncation and resume, safe-reconnect interruptibility / sibling deadlock, proxy-mode mutation
of quota-paused items, start_all() quota semantics, per-route quota snapshot fields, remove() vs
worker resurrection, bounded magnet metadata fetch, net_utils and model hardening.
"""

from __future__ import annotations

import http.server
import ipaddress
import os
import socket
import socketserver
import struct
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from aether_dl import mega_engine
from aether_dl.database import Database
from aether_dl.downloader import DownloadManager, _DownloadCancelled, _QuotaCooldownError
from aether_dl.mega_engine import MegaQuotaExceeded, _stream_mega_parallel, stream_mega_file
from aether_dl.models import AppSettings, DownloadItem
from aether_dl.net_utils import filename_from_url, is_loopback_url
from aether_dl.proxy_manager import LocalSocksHttpRelay, NoHealthyProxyError
from aether_dl.quotas import QuotaTracker
from aether_dl import torrent_engine


# ───────────────────────────── shared loopback fixtures ─────────────────────────────


class _TCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


class _HTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def handle_error(self, request: object, client_address: object) -> None:
        return


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("closed")
        buf.extend(chunk)
    return bytes(buf)


def _recv_headers(sock: socket.socket) -> bytes:
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def _recv_all(sock: socket.socket, timeout: float = 10.0) -> bytes:
    sock.settimeout(timeout)
    out = bytearray()
    while True:
        try:
            chunk = sock.recv(65536)
        except socket.timeout:
            break
        if not chunk:
            break
        out.extend(chunk)
    return bytes(out)


class _HalfCloseSocks5Server:
    """Minimal RFC 1928/1929 SOCKS5 server that relays half-closes correctly (one pump thread per direction)."""

    def __init__(self, *, user: str = "", password: str = "", dns: dict[str, str] | None = None) -> None:
        self.user = user
        self.password = password
        self.dns = {k.lower(): v for k, v in (dns or {}).items()}
        self.events: list[dict[str, Any]] = []
        self.lock = threading.Lock()
        ref = self

        class _H(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                ref._serve(self.request)

        self._srv = _TCPServer(("127.0.0.1", 0), _H)
        self.port = int(self._srv.server_address[1])
        self._t = threading.Thread(target=self._srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self._t.start()

    @staticmethod
    def _pipe(src: socket.socket, dst: socket.socket) -> None:
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def _serve(self, cli: socket.socket) -> None:
        up: socket.socket | None = None
        try:
            cli.settimeout(10.0)
            _ver, nm = _recv_exact(cli, 2)
            methods = _recv_exact(cli, nm)
            if self.user or self.password:
                if 0x02 not in methods:
                    cli.sendall(b"\x05\xff")
                    return
                cli.sendall(b"\x05\x02")
                _av, ul = _recv_exact(cli, 2)
                u = _recv_exact(cli, ul).decode()
                pl = _recv_exact(cli, 1)[0]
                p = _recv_exact(cli, pl).decode()
                if (u, p) != (self.user, self.password):
                    cli.sendall(b"\x01\x01")
                    return
                cli.sendall(b"\x01\x00")
            else:
                cli.sendall(b"\x05\x00")
            _v, _cmd, _r, atyp = _recv_exact(cli, 4)
            if atyp == 0x01:
                host = str(ipaddress.IPv4Address(_recv_exact(cli, 4)))
            elif atyp == 0x04:
                host = str(ipaddress.IPv6Address(_recv_exact(cli, 16)))
            else:
                host = _recv_exact(cli, _recv_exact(cli, 1)[0]).decode()
            port = struct.unpack("!H", _recv_exact(cli, 2))[0]
            with self.lock:
                self.events.append({"host": host, "port": port, "atyp": atyp})
            up = socket.create_connection((self.dns.get(host.lower(), host), port), timeout=10.0)
            cli.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            cli.settimeout(None)
            up.settimeout(None)
            t = threading.Thread(target=self._pipe, args=(up, cli), daemon=True)
            t.start()
            self._pipe(cli, up)
            t.join(timeout=15.0)
        except Exception:
            pass
        finally:
            for s in (up, cli):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass

    def close(self) -> None:
        self._srv.shutdown()
        self._srv.server_close()


class _RawOrigin:
    """Raw TCP origin: records the exact request bytes and replies via a scripted callback."""

    def __init__(self, responder: Any) -> None:
        self.requests: list[bytes] = []
        self.lock = threading.Lock()
        ref = self

        class _H(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                sock = self.request
                sock.settimeout(10.0)
                try:
                    raw = _recv_headers(sock)
                    with ref.lock:
                        ref.requests.append(raw)
                    responder(sock, raw)
                except Exception:
                    pass

        self._srv = _TCPServer(("127.0.0.1", 0), _H)
        self.port = int(self._srv.server_address[1])
        self._t = threading.Thread(target=self._srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self._t.start()

    def close(self) -> None:
        self._srv.shutdown()
        self._srv.server_close()


# ───────────────────────────── 1. LocalSocksHttpRelay ─────────────────────────────


class LocalSocksRelayHygieneTests(unittest.TestCase):
    def setUp(self) -> None:
        self.socks = _HalfCloseSocks5Server(user="relayU", password="R3lay#Pass", dns={"origin.test": "127.0.0.1"})
        self.relay = LocalSocksHttpRelay("127.0.0.1", self.socks.port, username="relayU", password="R3lay#Pass")

    def tearDown(self) -> None:
        self.relay.close()
        self.socks.close()

    def _relay_conn(self) -> socket.socket:
        return socket.create_connection(("127.0.0.1", self.relay.port), timeout=10.0)

    def test_plain_http_strips_proxy_headers_rewrites_origin_form_and_host(self) -> None:
        body = b"origin-payload-OK"

        def responder(sock: socket.socket, _raw: bytes) -> None:
            sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body))

        origin = _RawOrigin(responder)
        try:
            cli = self._relay_conn()
            try:
                req = (
                    f"GET http://origin.test:{origin.port}/dl/file.bin;jsessionid=AbC?x=1&y=%20 HTTP/1.1\r\n"
                    f"Host: stale.example.invalid\r\n"
                    f"Proxy-Authorization: Basic c2VjcmV0OnNlY3JldA==\r\n"
                    f"Proxy-Connection: keep-alive\r\n"
                    f"Keep-Alive: timeout=5\r\n"
                    f"Connection: keep-alive\r\n"
                    f"User-Agent: aether-test\r\n\r\n"
                ).encode()
                cli.sendall(req)
                resp = _recv_all(cli)
            finally:
                cli.close()
            self.assertTrue(resp.startswith(b"HTTP/1.1 200 OK"), resp[:80])
            self.assertTrue(resp.endswith(body))
            self.assertEqual(len(origin.requests), 1)
            sent = origin.requests[0].decode("iso-8859-1")
            first = sent.split("\r\n", 1)[0]
            # Origin-form with ';' path params + query preserved (urlparse would drop ';jsessionid=AbC')
            self.assertEqual(first, "GET /dl/file.bin;jsessionid=AbC?x=1&y=%20 HTTP/1.1")
            low = sent.lower()
            self.assertNotIn("proxy-authorization", low)
            self.assertNotIn("proxy-connection", low)
            self.assertNotIn("keep-alive:", low)
            self.assertNotIn("c2vjcmv0", low)
            self.assertIn(f"\r\nHost: origin.test:{origin.port}\r\n", sent)
            self.assertNotIn("stale.example.invalid", sent)
            self.assertEqual(low.count("\r\nconnection:"), 1)
            self.assertIn("\r\nConnection: close\r\n", sent)
            self.assertIn("User-Agent: aether-test", sent)
            # Remote DNS: SOCKS server saw the hostname (atyp=0x03), not a locally-resolved IP
            self.assertEqual(self.socks.events[-1]["host"], "origin.test")
            self.assertEqual(self.socks.events[-1]["atyp"], 0x03)
        finally:
            origin.close()

    def test_plain_http_inserts_missing_host_header(self) -> None:
        def responder(sock: socket.socket, _raw: bytes) -> None:
            sock.sendall(b"HTTP/1.0 204 No Content\r\n\r\n")

        origin = _RawOrigin(responder)
        try:
            cli = self._relay_conn()
            try:
                cli.sendall(f"GET http://origin.test:{origin.port} HTTP/1.0\r\n\r\n".encode())
                resp = _recv_all(cli)
            finally:
                cli.close()
            self.assertTrue(resp.startswith(b"HTTP/1.0 204"))
            sent = origin.requests[0].decode("iso-8859-1")
            self.assertTrue(sent.startswith("GET / HTTP/1.0\r\nHost: origin.test:"), sent)
        finally:
            origin.close()

    def test_half_closed_client_still_receives_slow_complete_response(self) -> None:
        payload = os.urandom(256 * 1024)

        def responder(sock: socket.socket, _raw: bytes) -> None:
            time.sleep(0.7)  # origin thinks for longer than the old 200ms idle drain window
            sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(payload))
            for i in range(0, len(payload), 64 * 1024):
                sock.sendall(payload[i : i + 64 * 1024])
                time.sleep(0.3)

        origin = _RawOrigin(responder)
        try:
            cli = self._relay_conn()
            try:
                cli.sendall(f"GET http://origin.test:{origin.port}/slow HTTP/1.1\r\nHost: origin.test\r\n\r\n".encode())
                cli.shutdown(socket.SHUT_WR)  # client half-closes immediately after its request
                resp = _recv_all(cli, timeout=15.0)
            finally:
                cli.close()
            self.assertIn(b"\r\n\r\n", resp)
            self.assertEqual(resp.split(b"\r\n\r\n", 1)[1], payload)
        finally:
            origin.close()

    def test_connect_tunnel_half_close_is_not_truncated(self) -> None:
        payload = os.urandom(300 * 1024)

        def responder(sock: socket.socket, raw: bytes) -> None:
            # Echo-style protocol: read client bytes until EOF, then slowly stream the reply
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
            time.sleep(0.6)
            for i in range(0, len(payload), 75 * 1024):
                sock.sendall(payload[i : i + 75 * 1024])
                time.sleep(0.25)

        origin = _RawOrigin(responder)
        try:
            cli = self._relay_conn()
            try:
                cli.sendall(f"CONNECT origin.test:{origin.port} HTTP/1.1\r\nHost: origin.test\r\n\r\n".encode())
                hdr = _recv_headers(cli)
                self.assertTrue(hdr.startswith(b"HTTP/1.1 200"), hdr)
                cli.sendall(b"PING\r\n\r\n")
                cli.shutdown(socket.SHUT_WR)
                got = _recv_all(cli, timeout=15.0)
            finally:
                cli.close()
            self.assertEqual(got, payload)
        finally:
            origin.close()

    def test_connect_with_garbage_port_is_rejected_without_socks_dial(self) -> None:
        before = len(self.socks.events)
        cli = self._relay_conn()
        try:
            cli.sendall(b"CONNECT origin.test:notaport HTTP/1.1\r\n\r\n")
            resp = _recv_all(cli, timeout=5.0)
        finally:
            cli.close()
        self.assertTrue(resp.startswith(b"HTTP/1.1 400"), resp)
        self.assertEqual(len(self.socks.events), before)

        cli2 = self._relay_conn()
        try:
            cli2.sendall(b"GET /x HTTP/1.1\r\nHost: origin.test:notaport\r\n\r\n")
            resp2 = _recv_all(cli2, timeout=5.0)
        finally:
            cli2.close()
        self.assertTrue(resp2.startswith(b"HTTP/1.1 400"), resp2)
        self.assertEqual(len(self.socks.events), before)

    def test_relay_close_under_concurrent_clients_leaks_no_sockets(self) -> None:
        def responder(sock: socket.socket, _raw: bytes) -> None:
            time.sleep(0.2)
            sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")

        origin = _RawOrigin(responder)
        try:
            results: list[bytes] = []
            lock = threading.Lock()

            def client() -> None:
                try:
                    c = self._relay_conn()
                    try:
                        c.sendall(f"GET http://origin.test:{origin.port}/x HTTP/1.1\r\nHost: o\r\n\r\n".encode())
                        r = _recv_all(c, timeout=5.0)
                    finally:
                        c.close()
                    with lock:
                        results.append(r)
                except OSError:
                    pass

            threads = [threading.Thread(target=client) for _ in range(12)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10.0)
            self.assertEqual(sum(1 for r in results if r.endswith(b"ok")), 12)
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and self.relay.active_connections:
                time.sleep(0.02)
            self.assertEqual(self.relay.active_connections, 0)
            self.assertEqual(len(self.relay._active_socks), 0)
        finally:
            origin.close()


# ───────────────────────────── 2. MEGA parallel AES-CTR crash safety ─────────────────────────────


_MEGA_KEY = bytes(range(1, 17))
_MEGA_NONCE = bytes(range(17, 25))


def _mega_encrypt(plain: bytes) -> bytes:
    enc = Cipher(algorithms.AES(_MEGA_KEY), modes.CTR(_MEGA_NONCE + b"\x00" * 8)).encryptor()
    return enc.update(plain) + enc.finalize()


class _MegaOrigin:
    """Loopback MEGA storage node with scriptable per-chunk failure modes."""

    def __init__(self, cipher: bytes) -> None:
        self.cipher = cipher
        self.mode = "ok"
        self.cut_at = 0
        self.lock = threading.Lock()
        self.ranges: list[tuple[int, int]] = []
        ref = self

        class _H(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                total = len(ref.cipher)
                rng = self.headers.get("Range") or ""
                start, end = 0, total - 1
                if rng.startswith("bytes="):
                    s_raw, e_raw = rng[6:].split("-", 1)
                    start = int(s_raw or 0)
                    end = min(int(e_raw) if e_raw else total - 1, total - 1)
                with ref.lock:
                    ref.ranges.append((start, end))
                    mode = ref.mode
                if mode == "quota_chunk0" and start == 0:
                    time.sleep(0.35)  # let sibling chunks write real data at 25/50/75% first
                    self.send_response(509)
                    self.send_header("X-MEGA-Time-Left", "900")
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    return
                body = ref.cipher[start : end + 1]
                self.send_response(206 if rng else 200)
                self.send_header("Content-Type", "application/octet-stream")
                if rng:
                    self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if mode == "cut_chunk0":
                    if start == 0:
                        self.wfile.write(body[: ref.cut_at])
                        self.wfile.flush()
                        return
                    if start == ref.cut_at:
                        # Persistent failure at cut point exhausts per-worker retries so truncation/resume is verified
                        return
                if mode == "transient_cut_chunk0" and start == 0:
                    self.wfile.write(body[: ref.cut_at])
                    self.wfile.flush()
                    return
                for i in range(0, len(body), 32 * 1024):
                    self.wfile.write(body[i : i + 32 * 1024])
                    if mode == "quota_chunk0":
                        time.sleep(0.01)

        self._srv = _HTTPServer(("127.0.0.1", 0), _H)
        self.port = int(self._srv.server_address[1])
        self.url = f"http://127.0.0.1:{self.port}/mega_dl/ticket"
        self._t = threading.Thread(target=self._srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self._t.start()

    def close(self) -> None:
        self._srv.shutdown()
        self._srv.server_close()


class MegaParallelCrashSafetyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.plain = os.urandom(2 * 1024 * 1024 + 333)  # >= 2 MiB threshold, non-16B-aligned total
        cls.cipher = _mega_encrypt(cls.plain)

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.part = Path(self.tmp.name) / "mega.bin.aetherpart"
        self.origin = _MegaOrigin(self.cipher)
        self.updates: list[tuple[list[dict[str, int]], int]] = []

    def tearDown(self) -> None:
        self.origin.close()
        self.tmp.cleanup()

    def _run(self, start_offset: int = 0, chunks: int = 4) -> bool:
        return _stream_mega_parallel(
            self.origin.url,
            _MEGA_KEY,
            _MEGA_NONCE,
            self.part,
            len(self.cipher),
            chunks,
            consume_rate=lambda n, s: None,
            should_stop=lambda: False,
            on_chunk=lambda w, t: None,
            on_chunks_update=lambda ch, w, t: self.updates.append(([dict(c) for c in ch], w)),
            start_offset=start_offset,
        )

    def test_http509_on_chunk0_truncates_holes_and_rotated_resume_is_byte_exact(self) -> None:
        self.origin.mode = "quota_chunk0"
        with self.assertRaises(MegaQuotaExceeded) as cm:
            self._run()
        self.assertEqual(cm.exception.wait_seconds, 900)
        # Sibling chunks DID write real bytes at 25/50/75% before chunk 0 hit HTTP 509 ...
        self.assertTrue(
            any(any(c["current"] > c["start"] for c in ch if c["start"] > 0) for ch, _ in self.updates if ch),
            "expected sibling chunks to make progress before the 509",
        )
        # ... but the preallocated file must be truncated to the contiguous prefix (0), never left full-size!
        self.assertEqual(self.part.stat().st_size, 0)
        self.assertEqual(self.updates[-1], ([], 0))

        # Rotated route: fresh parallel resume from the persisted prefix reproduces the exact plaintext
        self.origin.mode = "ok"
        self.updates.clear()
        self.assertTrue(self._run(start_offset=self.part.stat().st_size))
        self.assertEqual(self.part.read_bytes(), self.plain)

    def test_mid_chunk_cut_keeps_unaligned_prefix_and_ctr_resume_is_byte_exact(self) -> None:
        self.origin.mode = "cut_chunk0"
        self.origin.cut_at = 100_003  # deliberately not 16-byte aligned
        with self.assertRaises(Exception):
            self._run()
        prefix = self.part.stat().st_size
        self.assertGreater(prefix, 0)
        self.assertLessEqual(prefix, 100_003)
        self.assertLess(prefix, len(self.plain))
        self.assertEqual(self.part.read_bytes(), self.plain[:prefix])
        self.assertEqual(self.updates[-1], ([], prefix))

        self.origin.mode = "ok"
        self.assertTrue(self._run(start_offset=prefix, chunks=3))
        self.assertEqual(self.part.read_bytes(), self.plain)
        # Every resumed Range request started at/after the preserved prefix
        self.assertTrue(all(s >= prefix for s, _e in self.origin.ranges[-3:]))

    def test_transient_mid_chunk_cut_self_heals_per_worker_without_discarding_peers(self) -> None:
        self.origin.mode = "transient_cut_chunk0"
        self.origin.cut_at = 100_003  # deliberately not 16-byte aligned
        self.assertTrue(self._run())
        self.assertEqual(self.part.read_bytes(), self.plain)
        # Worker 0 retried seamlessly from the unaligned cut offset while peers finished once
        self.assertTrue(any(s == 100_003 for s, _e in self.origin.ranges))

    def test_failure_after_preallocation_never_leaves_full_size_zero_filled_part(self) -> None:
        self.part.write_bytes(self.plain[:4096])
        with patch.object(mega_engine, "_make_mega_http_client", side_effect=RuntimeError("socksio missing")):
            with self.assertRaises(RuntimeError):
                self._run(start_offset=4096)
        self.assertEqual(self.part.stat().st_size, 4096)
        self.assertEqual(self.part.read_bytes(), self.plain[:4096])
        self.assertEqual(self.updates[-1], ([], 4096))

    def test_stream_mega_file_transient_client_failure_never_reports_zero_filled_file_complete(self) -> None:
        total = len(self.cipher)
        meta = {
            "filename": "mega.bin",
            "size": total,
            "dl_url": self.origin.url,
            "aes_key": _MEGA_KEY,
            "iv_nonce": _MEGA_NONCE,
        }
        real_factory = mega_engine._make_mega_http_client
        calls = {"n": 0}

        def flaky_factory(**kwargs: Any) -> httpx.Client:
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("transient proxy client construction failure")
            return real_factory(**kwargs)

        url = "https://mega.nz/file/AbCdEf#" + mega_engine.mega_b64encode(b"\x00" * 32)
        with patch.object(mega_engine, "fetch_mega_file_download", return_value=meta), patch.object(
            mega_engine, "_make_mega_http_client", side_effect=flaky_factory
        ):
            stream_mega_file(
                url,
                url,
                self.part,
                lambda n, s: None,
                lambda: False,
                lambda w, t: None,
                max_chunks=4,
                preallocate_fn=lambda fd, n: os.ftruncate(fd, n),
            )
        # Old behaviour: fallocated full-size file of zeros was declared complete by the single-stream fallback
        self.assertEqual(self.part.read_bytes(), self.plain)


# ───────────────────────────── 3. DownloadManager races / state machine ─────────────────────────────


class _MgrHarness(unittest.TestCase):
    def make_mgr(self, **settings_kw: Any) -> DownloadManager:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.db = Database(Path(self._tmp.name) / "s.db")
        self.addCleanup(self.db.close)
        base = {"download_dir": self._tmp.name, "max_concurrent": 3, "proxy_mode": "off"}
        base.update(settings_kw)
        self.settings = AppSettings.from_dict(base)
        mgr = DownloadManager(self.db, self.settings)
        mgr._run_worker = lambda *a, **k: None  # type: ignore[method-assign]  # never touch the network
        self.addCleanup(mgr.shutdown)
        return mgr


class ReconnectInterruptAndDeadlockTests(_MgrHarness):
    def _cfg(self, mgr: DownloadManager, cmd: str) -> None:
        mgr.settings.reconnect_enabled = True
        mgr.settings.reconnect_command = cmd
        mgr.settings.reconnect_wait_for_active = True
        mgr._reconnect_poll_interval = 0.01
        mgr._reconnect_poll_attempts = 3

    @unittest.skipIf(os.name == "nt" or sys.platform == "win32", "POSIX shell process-group reconnect test")
    def test_pause_interrupts_hung_reconnect_script_and_kills_process_group(self) -> None:
        mgr = self.make_mgr()
        pid_file = Path(self._tmp.name) / "pid"
        self._cfg(mgr, f"echo $$ > {pid_file}; exec sleep 30")
        stop_ev = threading.Event()
        out: dict[str, Any] = {}
        with patch.object(mgr, "_probe_direct_ip", return_value="203.0.113.1"):
            t = threading.Thread(
                target=lambda: out.update(mgr._try_safe_reconnect(trigger_download_id="t1", should_stop=stop_ev.is_set))
            )
            t0 = time.monotonic()
            t.start()
            deadline = time.monotonic() + 5.0
            while not (pid_file.exists() and pid_file.read_text().strip()) and time.monotonic() < deadline:
                time.sleep(0.02)
            pid = int(pid_file.read_text().strip())
            stop_ev.set()
            t.join(timeout=5.0)
        self.assertFalse(t.is_alive(), "reconnect did not honour pause within 5s (old code blocked 60s)")
        self.assertLess(time.monotonic() - t0, 5.0)
        self.assertFalse(out["ok"])
        self.assertIn("cancelled", out["message"].lower())
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)
        self.assertIsNone(mgr._reconnect_proc)
        self.assertFalse(mgr._reconnect_pending)
        self.assertTrue(mgr._reconnect_lock.acquire(timeout=0.5))
        mgr._reconnect_lock.release()

    @unittest.skipIf(os.name == "nt" or sys.platform == "win32", "POSIX shell process-group reconnect test")
    def test_shutdown_interrupts_reconnect_wait_for_lock_and_script(self) -> None:
        mgr = self.make_mgr()
        self._cfg(mgr, "sleep 30")
        mgr._reconnect_lock.acquire()  # simulate a sibling holding the lock forever
        out: dict[str, Any] = {}
        t = threading.Thread(target=lambda: out.update(mgr._try_safe_reconnect(trigger_download_id="w")))
        t.start()
        time.sleep(0.3)
        self.assertIn("w", mgr._reconnect_waiters)
        mgr._stop_manager.set()
        t.join(timeout=3.0)
        mgr._reconnect_lock.release()
        self.assertFalse(t.is_alive())
        self.assertFalse(out["ok"])
        self.assertNotIn("w", mgr._reconnect_waiters)

    def test_two_quota_blocked_workers_do_not_deadlock_and_share_one_ip_rotation(self) -> None:
        mgr = self.make_mgr()
        counter_file = Path(self._tmp.name) / "runs"
        self._cfg(mgr, f'echo run >> "{counter_file}"')
        block = threading.Event()
        self.addCleanup(block.set)
        for did in ("wA", "wB"):
            it = DownloadItem(url=f"https://1fichier.com/?{did}", filename=f"{did}.bin", save_dir=self._tmp.name, id=did)
            it.status = "downloading"
            it.supports_range = False  # non-resumable: lock holder would wait forever for it (old deadlock)
            with mgr._lock:
                mgr._items[did] = it
                fake = threading.Thread(target=block.wait, daemon=True)
                fake.start()
                mgr._active_threads[did] = fake

        ip_calls = {"n": 0}
        ip_lock = threading.Lock()

        def fake_ip(probe_url: str | None = None) -> str:
            with ip_lock:
                ip_calls["n"] += 1
                return "203.0.113.1" if ip_calls["n"] == 1 else "203.0.113.2"

        results: dict[str, dict[str, Any]] = {}
        with patch.object(mgr, "_probe_direct_ip", side_effect=fake_ip):
            threads = [
                threading.Thread(target=lambda d=d: results.update({d: mgr._try_safe_reconnect(trigger_download_id=d, host_key="1fichier")}))
                for d in ("wA", "wB")
            ]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=8.0)
        self.assertTrue(all(not t.is_alive() for t in threads), "sibling reconnect deadlock")
        self.assertTrue(results["wA"]["ok"] and results["wB"]["ok"], results)
        self.assertEqual(counter_file.read_text().count("run"), 1, "command must run exactly once")
        self.assertEqual(mgr._reconnect_waiters, set())


class SettingsMutationAndQuotaStateTests(_MgrHarness):
    def test_always_proxy_to_off_recomputes_stale_proxy_quota_timers(self) -> None:
        mgr = self.make_mgr(proxy_mode="always_proxy", quota_auto_resume=False)
        added = mgr.proxies.add_proxies("socks5h://127.0.0.1:1080")
        pid = added[0]["id"]
        mgr.quotas.set_cooldown("1fichier", 1800, "proxy 509", route_id=pid)
        it = DownloadItem(url="https://1fichier.com/?abc", filename="q.bin", save_dir=self._tmp.name, host_key="1fichier")
        it.status = "paused"
        it.quota_reset_at = time.time() + 1800
        mgr.enqueue_items([it])
        with mgr._lock:
            mgr._items[it.id].status = "paused"
            mgr._items[it.id].quota_reset_at = time.time() + 1800

        new_settings = AppSettings.from_dict({**mgr.settings.to_dict(), "proxy_mode": "off"})
        mgr.update_settings(new_settings)
        with mgr._lock:
            reset_at = mgr._items[it.id].quota_reset_at
        self.assertLessEqual(reset_at, time.time() + 1.0, "direct route is free; stale proxy timer must not block")
        persisted = next(d for d in self.db.get_all_downloads() if d.id == it.id)
        self.assertLessEqual(persisted.quota_reset_at, time.time() + 1.0)

        # Back to always_proxy: proxy route is still cooling -> timer restored to the proxy reset
        mgr.update_settings(AppSettings.from_dict({**new_settings.to_dict(), "proxy_mode": "always_proxy"}))
        with mgr._lock:
            self.assertGreater(mgr._items[it.id].quota_reset_at, time.time() + 1700)

    def test_start_all_keeps_cooling_items_paused_but_queues_failed_and_expired(self) -> None:
        mgr = self.make_mgr()
        mgr.quotas.set_cooldown("1fichier", 1800, "509", route_id="direct")
        cooling = DownloadItem(url="https://1fichier.com/?c", filename="c.bin", save_dir=self._tmp.name, host_key="1fichier")
        expired = DownloadItem(url="https://pixeldrain.com/u/x", filename="e.bin", save_dir=self._tmp.name, host_key="pixeldrain")
        failed = DownloadItem(url="https://example.org/f.bin", filename="f.bin", save_dir=self._tmp.name)
        mgr.enqueue_items([cooling, expired, failed])
        with mgr._lock:
            for did, st, qr in ((cooling.id, "paused", time.time() + 5), (expired.id, "paused", time.time() + 5), (failed.id, "failed", 0.0)):
                mgr._items[did].status = st
                mgr._items[did].quota_reset_at = qr
                mgr._items[did].error = "boom"
            # Hold the scheduler away from these rows while we assert
            mgr._reconnect_pending = True
        try:
            mgr.start_all()
            with mgr._lock:
                c = mgr._items[cooling.id]
                e = mgr._items[expired.id]
                f = mgr._items[failed.id]
                self.assertEqual(c.status, "paused")
                self.assertGreater(c.quota_reset_at, time.time() + 1700)
                self.assertEqual((e.status, e.quota_reset_at, e.error), ("queued", 0.0, ""))
                self.assertEqual((f.status, f.error), ("queued", ""))
        finally:
            mgr._reconnect_pending = False

    def test_quota_snapshot_distinguishes_direct_from_proxy_only_cooldowns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "q.db")
            try:
                qt = QuotaTracker(db)
                t_proxy = qt.set_cooldown("1fichier", 1800, "proxy 509", route_id="p1")
                snap = qt.get_snapshot()
                row = next(h for h in snap["hosts"] if h["host"] == "1fichier")
                self.assertEqual(row["direct_remaining_seconds"], 0)
                self.assertEqual(row["direct_reset_at"], 0.0)
                self.assertEqual(row["proxy_cooling_count"], 1)
                self.assertEqual(row["route_cooling_count"], 1)
                self.assertGreater(row["remaining_seconds"], 1700)  # host-level never claims 0 cooldowns
                self.assertAlmostEqual(row["earliest_reset_at"], t_proxy, places=2)
                self.assertEqual(snap["active_cooldowns"], 1)
                self.assertEqual(snap["active_route_cooldowns"], 1)
                self.assertEqual(qt.get_active_cooldown("1fichier", "direct"), 0.0)  # direct never blocked
                self.assertEqual(qt.get_earliest_cooldown("1fichier", ["direct", "p1"]), 0.0)

                t_direct = qt.set_cooldown("1fichier", 300, "direct 509", route_id="direct")
                row2 = next(h for h in qt.get_snapshot()["hosts"] if h["host"] == "1fichier")
                self.assertTrue(295 <= row2["direct_remaining_seconds"] <= 300)
                self.assertAlmostEqual(row2["direct_reset_at"], t_direct, places=2)
                self.assertEqual(row2["route_cooling_count"], 2)
                self.assertAlmostEqual(row2["earliest_reset_at"], t_direct, places=2)
                self.assertEqual([rc["route_id"] for rc in row2["route_cooldowns"]], ["direct", "p1"])

                qt.clear_cooldown("1fichier")
                row3 = next(h for h in qt.get_snapshot()["hosts"] if h["host"] == "1fichier")
                self.assertEqual((row3["route_cooling_count"], row3["remaining_seconds"], row3["earliest_reset_at"]), (0, 0, 0.0))
            finally:
                db.close()


class RemoveResurrectionStressTests(_MgrHarness):
    def test_remove_never_resurrected_by_concurrent_worker_style_persistence(self) -> None:
        mgr = self.make_mgr()
        items = [
            DownloadItem(url=f"https://example.org/{i}.bin", filename=f"{i}.bin", save_dir=self._tmp.name)
            for i in range(40)
        ]
        mgr.enqueue_items(items)
        with mgr._lock:
            for it in items:
                mgr._items[it.id].status = "downloading"
            mgr._reconnect_pending = True  # keep scheduler from touching them
        stop = threading.Event()

        def worker_like(did: str) -> None:
            n = 0
            while not stop.is_set():
                n += 1
                with mgr._lock:
                    it = mgr._items.get(did)
                    if it is not None:
                        it.downloaded_bytes = n
                        mgr.db.upsert_download(it)
                # Lock-free progress persistence path (status-gated UPDATE)
                mgr.db.update_download_progress(did, total_bytes=100, downloaded_bytes=n, speed_bps=1.0, eta_seconds=1)
                time.sleep(0.0005)

        threads = [threading.Thread(target=worker_like, args=(it.id,), daemon=True) for it in items]
        for t in threads:
            t.start()
        time.sleep(0.05)
        for it in items[::2]:
            mgr.remove(it.id, delete_file=True)
        time.sleep(0.15)
        stop.set()
        for t in threads:
            t.join(timeout=5.0)
        mgr._reconnect_pending = False
        persisted = {d.id for d in self.db.get_all_downloads()}
        removed = {it.id for it in items[::2]}
        self.assertEqual(persisted & removed, set(), "removed rows were resurrected in SQLite")
        self.assertEqual(persisted, {it.id for it in items[1::2]})

    def test_remove_delete_file_racing_final_rename_deletes_completed_output(self) -> None:
        mgr = self.make_mgr()
        out_file = Path(self._tmp.name) / "done.bin"
        out_file.write_bytes(b"x" * 1024)
        keep_file = Path(self._tmp.name) / "keep.bin"
        keep_file.write_bytes(b"k")
        keeper = DownloadItem(url="https://example.org/keep.bin", filename="keep.bin", save_dir=self._tmp.name)
        mgr.enqueue_items([keeper])
        with mgr._lock:
            mgr._delete_on_cancel.update({"gone", "gone2"})
        mgr._discard_cancelled_output("gone", out_file, self._tmp.name)
        self.assertFalse(out_file.exists())
        # Never delete a file still owned by another live item, nor the save root itself
        mgr._discard_cancelled_output("gone2", keep_file, self._tmp.name)
        self.assertTrue(keep_file.exists())
        mgr._discard_cancelled_output("gone2", Path(self._tmp.name), self._tmp.name)
        self.assertTrue(Path(self._tmp.name).is_dir())
        # Without a delete request (plain pause/cancel) the output stays
        other = Path(self._tmp.name) / "other.bin"
        other.write_bytes(b"o")
        mgr._discard_cancelled_output("not-requested", other, self._tmp.name)
        self.assertTrue(other.exists())

    def test_database_tombstone_blocks_late_worker_upsert_and_clear_completed_resurrection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "tomb.db")
            try:
                it1 = DownloadItem(url="https://e.org/1.bin", filename="1.bin", save_dir=tmp, id="del1")
                it2 = DownloadItem(url="https://e.org/2.bin", filename="2.bin", save_dir=tmp, id="done2", status="completed")
                it3 = DownloadItem(url="https://e.org/3.bin", filename="3.bin", save_dir=tmp, id="live3", status="downloading")
                db.upsert_downloads_batch([it1, it2, it3], allow_resurrect=True)

                # Delete del1 + clear completed done2, then simulate late worker upserts racing in
                db.delete_download("del1")
                cleared = db.clear_completed_downloads()
                self.assertEqual(cleared, ["done2"])

                it1.downloaded_bytes = 999
                db.upsert_download(it1)  # must NOT resurrect!
                db.upsert_downloads_batch([it1, it2, it3])  # only live3 should remain!
                remaining_ids = {d.id for d in db.get_all_downloads()}
                self.assertEqual(remaining_ids, {"live3"})

                # Explicit re-enqueue with allow_resurrect=True succeeds cleanly
                db.upsert_download(it1, allow_resurrect=True)
                self.assertEqual({d.id for d in db.get_all_downloads()}, {"del1", "live3"})
            finally:
                db.close()

    def test_remove_mid_filehost_resolve_cancels_cleanly_without_keyerror_or_orphan_part(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        db = Database(Path(tmp.name) / "race.db")
        self.addCleanup(db.close)
        mgr = DownloadManager(db, AppSettings.from_dict({"download_dir": tmp.name, "max_concurrent": 2}))
        self.addCleanup(mgr.shutdown)

        entered_resolve = threading.Event()
        release_resolve = threading.Event()

        def slow_resolve(*_args: Any, **_kwargs: Any) -> list[Any]:
            entered_resolve.set()
            release_resolve.wait(timeout=5.0)
            from aether_dl.models import GrabbedItem

            return [GrabbedItem(url="https://1fichier.com/?z", resolved_url="http://127.0.0.1:9/f.bin", filename="f.bin")]

        with patch("aether_dl.downloader.is_file_host", return_value=True), patch(
            "aether_dl.downloader.resolve_file_host", side_effect=slow_resolve
        ):
            dl = DownloadItem(url="https://1fichier.com/?z", filename="f.bin", save_dir=tmp.name, id="midres1")
            part_file = Path(tmp.name) / "f.bin.aetherpart"
            part_file.write_bytes(b"partial")
            dl.downloaded_bytes = 7
            mgr.enqueue_items([dl])
            self.assertTrue(entered_resolve.wait(timeout=5.0))
            mgr.remove("midres1", delete_file=True)
            release_resolve.set()
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                with mgr._lock:
                    t = mgr._active_threads.get("midres1")
                if t is None or not t.is_alive():
                    break
                time.sleep(0.02)

        self.assertEqual(db.get_all_downloads(), [])
        self.assertFalse(part_file.exists())


# ───────────────────────────── 4. torrent / net_utils / models hardening ─────────────────────────────


def _benc(obj: object) -> bytes:
    if isinstance(obj, int):
        return f"i{obj}e".encode()
    if isinstance(obj, bytes):
        return f"{len(obj)}:".encode() + obj
    if isinstance(obj, str):
        return _benc(obj.encode())
    if isinstance(obj, dict):
        items = sorted((k.encode() if isinstance(k, str) else k, v) for k, v in obj.items())
        return b"d" + b"".join(_benc(k) + _benc(v) for k, v in items) + b"e"
    raise TypeError(type(obj))


class _LazyStream(httpx.SyncByteStream):
    def __init__(self, gen_fn: Any) -> None:
        self._gen = gen_fn()

    def __iter__(self) -> Any:
        return self._gen


class TorrentNetModelHardeningTests(unittest.TestCase):
    def _fetch_with_transport(self, handler: Any, info_hash: str, timeout: float = 2.5) -> bytes | None:
        def factory(**kwargs: Any) -> httpx.Client:
            kwargs.pop("proxy_url", None)
            kwargs.pop("target_url", None)
            return httpx.Client(transport=httpx.MockTransport(handler), **kwargs)

        with tempfile.TemporaryDirectory() as tmp, patch.object(
            torrent_engine, "_torrents_store_dir", return_value=Path(tmp)
        ), patch.object(torrent_engine, "_make_torrent_http_client", side_effect=factory):
            return torrent_engine.fetch_magnet_torrent_bytes(info_hash, timeout=timeout)

    def test_magnet_cache_fetch_is_size_and_wall_clock_bounded(self) -> None:
        info = {"name": "x.iso", "piece length": 16384, "pieces": b"\x01" * 20, "length": 10}
        good = _benc({"info": info})
        good_hash = __import__("hashlib").sha1(_benc(info)).hexdigest()
        self.assertEqual(self._fetch_with_transport(lambda req: httpx.Response(200, content=good), good_hash), good)

        pulled = {"n": 0}

        def huge_stream() -> Any:
            piece = b"\x00" * (1024 * 1024)
            for _ in range(64):  # 64 MiB "torrent" without Content-Length
                pulled["n"] += len(piece)
                yield piece

        res = self._fetch_with_transport(lambda req: httpx.Response(200, stream=_LazyStream(huge_stream)), good_hash)
        self.assertIsNone(res)
        self.assertLessEqual(pulled["n"], torrent_engine.MAX_MAGNET_TORRENT_BYTES + 2 * 1024 * 1024)

        declared = self._fetch_with_transport(
            lambda req: httpx.Response(200, headers={"Content-Length": str(50 * 1024 * 1024)}, content=b""), good_hash
        )
        self.assertIsNone(declared)

        def slow_drip() -> Any:
            for _ in range(100):
                time.sleep(0.15)
                yield b"d"

        t0 = time.monotonic()
        self.assertIsNone(
            self._fetch_with_transport(lambda req: httpx.Response(200, stream=_LazyStream(slow_drip)), good_hash, timeout=0.5)
        )
        self.assertLess(time.monotonic() - t0, 3.0)

    def test_libtorrent_session_cannot_be_resurrected_after_shutdown(self) -> None:
        class _FakeLt:
            __version__ = "2.0.test"

        mgr = torrent_engine.LibtorrentSessionManager()
        mgr.shutdown()
        with patch.object(torrent_engine, "_import_libtorrent", return_value=_FakeLt()):
            with self.assertRaisesRegex(RuntimeError, "shutting down"):
                mgr.ensure_running()
        self.assertIsNone(mgr._ses)

    def test_net_utils_filename_never_leaks_userinfo_and_loopback_aliases_bypass_proxy(self) -> None:
        name = filename_from_url("http://alice:s3cret@files.example.org/", "application/zip")
        self.assertNotIn("alice", name)
        self.assertNotIn("s3cret", name)
        self.assertTrue(name.startswith("files.example.org"))
        v6 = filename_from_url("http://[2001:db8::1]:8080/")
        self.assertNotIn("[", v6)
        for url in ("http://0.0.0.0:8080/x", "http://127.1/x", "http://0x7f.1/x", "http://2130706433/", "http://[::]:9/"):
            self.assertTrue(is_loopback_url(url), url)
        for url in ("http://10.0.0.1/", "http://1.2.3.4/", "http://example.com/", "http://8.8.8.8:53/"):
            self.assertFalse(is_loopback_url(url), url)

    def test_download_item_from_dict_survives_corrupted_sqlite_values(self) -> None:
        corrupt = DownloadItem.from_dict(
            {
                "id": "c1",
                "url": "https://e.org/a",
                "filename": "a.bin",
                "save_dir": "/tmp",
                "total_bytes": "abc",
                "downloaded_bytes": "123456",
                "speed_bps": "inf",
                "eta_seconds": None,
                "created_at": "",
                "quota_reset_at": "nan",
                "priority": "2.7",
                "chunks": [{"id": 0, "start": 0, "end": 99, "current": 50}, "garbage"],
            }
        )
        self.assertEqual(corrupt.total_bytes, 0)
        self.assertEqual(corrupt.speed_bps, 0.0)
        self.assertEqual(corrupt.quota_reset_at, 0.0)
        self.assertEqual(corrupt.priority, 2)
        self.assertGreater(corrupt.created_at, 0)
        # Corrupted chunk map => never trust the byte counter next to a possibly zero-filled preallocation
        self.assertEqual(corrupt.chunks, [])
        self.assertEqual(corrupt.downloaded_bytes, 0)

        ok = DownloadItem.from_dict(
            {
                "id": "c2",
                "url": "u",
                "filename": "b",
                "save_dir": "/tmp",
                "downloaded_bytes": 70,
                "chunks": [{"id": 0, "start": 0, "end": 49, "current": 999}, {"id": 1, "start": 50, "end": 99, "current": "60"}],
            }
        )
        self.assertEqual(ok.downloaded_bytes, 70)
        self.assertEqual(ok.chunks, [{"id": 0, "start": 0, "end": 49, "current": 50}, {"id": 1, "start": 50, "end": 99, "current": 60}])


# ───────────────────────────── 5. Round 1 cross-module regression tests ─────────────────────────────


class Round1CrossModuleRegressionTests(unittest.TestCase):
    def _make_live_mgr(self, **settings_kw: Any) -> tuple[DownloadManager, Database, Path]:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        db = Database(root / "r1.db")
        self.addCleanup(db.close)
        base: dict[str, Any] = {
            "download_dir": str(root),
            "max_concurrent": 2,
            "proxy_mode": "off",
            "notifications": False,
        }
        base.update(settings_kw)
        mgr = DownloadManager(db, AppSettings.from_dict(base))
        self.addCleanup(mgr.shutdown)
        return mgr, db, root

    @staticmethod
    def _wait_until(pred: Any, timeout: float = 5.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if pred():
                return True
            time.sleep(0.025)
        return bool(pred())

    def test_always_proxy_quota_exhaustion_never_runs_reconnect_or_probes_direct_ip(self) -> None:
        mgr, _db, root = self._make_live_mgr(
            proxy_mode="always_proxy",
            reconnect_enabled=True,
        )
        mgr.settings.reconnect_command = f"echo leaked > {root / 'reconnect_ran'}"
        mgr.proxies.add_proxies("socks5h://127.0.0.1:1081\nsocks5h://127.0.0.1:1082")

        probe_calls = {"n": 0}
        seen_proxies: list[str] = []

        def fake_probe(probe_url: str | None = None) -> str:
            probe_calls["n"] += 1
            return "203.0.113.99"

        def quota_fail(download_id: str, pause_ev: Any, cancel_ev: Any, *, proxy_url: str | None = None) -> Path:
            seen_proxies.append(str(proxy_url or ""))
            raise _QuotaCooldownError(600, "1fichier", "509 Bandwidth limit exceeded")

        with patch.object(mgr, "_probe_direct_ip", side_effect=fake_probe), patch.object(
            mgr, "_download_http", side_effect=quota_fail
        ):
            dl = DownloadItem(
                url="https://1fichier.com/?alwaysproxy1",
                filename="ap.bin",
                save_dir=str(root),
                host_key="1fichier",
                id="ap-1",
            )
            mgr.enqueue_items([dl])
            self.assertTrue(
                self._wait_until(lambda: mgr._items["ap-1"].status == "paused" and mgr._items["ap-1"].quota_reset_at > 0),
                "item did not pause on quota after exhausting proxies",
            )
            # Even if called directly as a non-manual worker fallback, always_proxy must refuse without probing
            direct_res = mgr._try_safe_reconnect(trigger_download_id="ap-1", host_key="1fichier")
            self.assertFalse(direct_res["ok"])

        self.assertEqual(len(seen_proxies), 2)
        self.assertEqual(probe_calls["n"], 0, "always_proxy leaked a direct public-IP probe!")
        self.assertFalse((root / "reconnect_ran").exists(), "reconnect command must never run under always_proxy")
        self.assertEqual(mgr.quotas.get_active_cooldown("1fichier", "direct"), 0.0)

    def test_quota_paused_item_wakes_on_quarantine_expiry_and_reconciles_stale_route_badges(self) -> None:
        mgr, _db, root = self._make_live_mgr(proxy_mode="always_proxy", quota_auto_resume=True)
        added = mgr.proxies.add_proxies("http://127.0.0.1:8801#ExitAlpha\nhttp://127.0.0.1:8802#ExitBeta")
        p1_id, p2_id = added[0]["id"], added[1]["id"]

        # Quarantine p2 briefly (0.45s); p1 will hit a 5-hour quota cooldown -> item pauses on p1 (now + 18000)
        with mgr.proxies._lock:
            mgr.proxies._quarantined_until[p2_id] = time.time() + 0.45

        def routed_http(download_id: str, pause_ev: Any, cancel_ev: Any, *, proxy_url: str | None = None) -> Path:
            if proxy_url and ":8801" in proxy_url:
                raise _QuotaCooldownError(18000, "1fichier", "Wait 5 hours")
            self.assertIn(":8802", str(proxy_url or ""))
            out = root / "woken.bin"
            out.write_bytes(b"ok-via-p2")
            return out

        with patch.object(mgr, "_download_http", side_effect=routed_http):
            dl = DownloadItem(
                url="https://1fichier.com/?wake1",
                filename="woken.bin",
                save_dir=str(root),
                host_key="1fichier",
                id="wake-1",
            )
            mgr.enqueue_items([dl])
            self.assertTrue(
                self._wait_until(
                    lambda: mgr._items["wake-1"].status == "paused"
                    and mgr._items["wake-1"].quota_reset_at > time.time() + 17000
                ),
                "expected initial 5-hour quota pause on p1 while p2 is quarantined",
            )
            # Without any manual resume(), p2's quarantine expiry must automatically wake and finish wake-1!
            self.assertTrue(
                self._wait_until(lambda: mgr._items["wake-1"].status == "completed", timeout=4.0),
                f"item stayed stuck on 5h quota timer after p2 quarantine expired: {mgr._items['wake-1'].to_dict()}",
            )
            self.assertEqual(mgr._items["wake-1"].route_id, p2_id)
            self.assertEqual((root / "woken.bin").read_bytes(), b"ok-via-p2")

        # Now verify reconcile_proxy_routes() refreshes/clears stale Via: badges on queued/paused/failed items
        mgr._reconnect_pending = True
        try:
            q_it = DownloadItem(url="https://1fichier.com/?q", filename="q.bin", save_dir=str(root), id="st-q", status="queued", route_id=p1_id, route_label="ExitAlpha")
            p_it = DownloadItem(url="https://1fichier.com/?p", filename="p.bin", save_dir=str(root), id="st-p", status="paused", route_id=p1_id, route_label="ExitAlpha")
            f_it = DownloadItem(url="https://1fichier.com/?f", filename="f.bin", save_dir=str(root), id="st-f", status="failed", route_id=p1_id, route_label="ExitAlpha")
            with mgr._lock:
                for x in (q_it, p_it, f_it):
                    mgr._items[x.id] = x
                mgr.db.upsert_downloads_batch([q_it, p_it, f_it], allow_resurrect=True)

            mgr.proxies.update_proxy(p1_id, {"label": "ExitAlphaRenamed"})
            mgr.reconcile_proxy_routes()
            for did in ("st-q", "st-p", "st-f"):
                self.assertEqual(mgr._items[did].route_label, "ExitAlphaRenamed")

            # Disable p1 while p2 is healthy & uncooled -> non-running always_proxy items reconcile onto p2
            mgr.proxies.update_proxy(p1_id, {"enabled": False})
            mgr.reconcile_proxy_routes()
            for did in ("st-q", "st-p", "st-f"):
                self.assertEqual((mgr._items[did].route_id, mgr._items[did].route_label), (p2_id, "ExitBeta"))

            # Switching proxy_mode -> "off" clears all stale Via: badges back to direct
            mgr.update_settings(AppSettings.from_dict({**mgr.settings.to_dict(), "proxy_mode": "off"}))
            for did in ("st-q", "st-p", "st-f"):
                self.assertEqual((mgr._items[did].route_id, mgr._items[did].route_label), ("direct", ""))
        finally:
            mgr._reconnect_pending = False

    def test_rotating_tor_isolate_quota_exhaustion_does_not_spin_and_wakes_immediately_on_new_proxy(self) -> None:
        mgr, _db, root = self._make_live_mgr(proxy_mode="always_proxy", quota_auto_resume=True)
        mgr.proxies.max_rotating_attempts_per_proxy = 3
        p1 = mgr.proxies.add_proxies("socks5h://127.0.0.1:9050#TorLocal")[0]
        p1_id = p1["id"]
        mgr.proxies.update_proxy(p1_id, {"tor_isolate": True})

        attempts: list[str] = []
        attempts_lock = threading.Lock()

        def tor_or_p2_http(download_id: str, pause_ev: Any, cancel_ev: Any, *, proxy_url: str | None = None) -> Path:
            p_str = str(proxy_url or "")
            with attempts_lock:
                attempts.append(p_str)
            if ":9050" in p_str:
                raise _QuotaCooldownError(3600, "1fichier", "Tor exit cooled")
            out = root / "rot_ok.bin"
            out.write_bytes(b"fresh-proxy-win")
            return out

        with patch.object(mgr, "_download_http", side_effect=tor_or_p2_http):
            dl = DownloadItem(
                url="https://1fichier.com/?rotspin1",
                filename="rot_ok.bin",
                save_dir=str(root),
                host_key="1fichier",
                id="rot-1",
            )
            mgr.enqueue_items([dl])
            self.assertTrue(
                self._wait_until(lambda: mgr._items["rot-1"].status == "paused" and mgr._items["rot-1"].quota_reset_at > 0),
                "rotating proxy item did not enter quota pause",
            )
            with attempts_lock:
                count_at_pause = len(attempts)
            self.assertEqual(count_at_pause, 3, "expected exactly max_rotating_attempts_per_proxy=3 circuits tried")
            self.assertGreater(mgr.quotas.get_active_cooldown("1fichier", p1_id), time.time() + 3500)
            self.assertGreater(mgr._items["rot-1"].quota_reset_at, time.time() + 3500)

            # Snapshot must preserve base p1 in route_cooldowns WITHOUT double-counting it alongside p1#tok1..3
            qsnap = mgr.quotas.get_snapshot()
            h_row = next(h for h in qsnap["hosts"] if h["host"] == "1fichier")
            rc_ids = [rc["route_id"] for rc in h_row["route_cooldowns"]]
            self.assertIn(p1_id, rc_ids)
            self.assertEqual(sum(1 for rid in rc_ids if rid.startswith(f"{p1_id}#")), 3)
            self.assertEqual(h_row["proxy_cooling_count"], 3)
            self.assertEqual(h_row["route_cooling_count"], 3)
            self.assertEqual(qsnap["active_route_cooldowns"], 3)

            # Wait across 3+ scheduler ticks (0.75s): item MUST stay paused without 250ms wake-pause spin!
            time.sleep(0.75)
            with attempts_lock:
                self.assertEqual(len(attempts), 3, f"infinite wake-pause spin detected: {len(attempts)} attempts!")
            self.assertEqual(mgr._items["rot-1"].status, "paused")

            # Adding a new healthy proxy p2 wakes the item immediately and skips base-cooled p1 straight to p2!
            p2 = mgr.proxies.add_proxies("http://127.0.0.1:8899#CleanExit")[0]
            self.assertTrue(
                self._wait_until(lambda: mgr._items["rot-1"].status == "completed", timeout=4.0),
                "adding p2 did not wake rotating-proxy quota-paused item",
            )
            with attempts_lock:
                self.assertEqual(len(attempts), 4, "select_route should skip base-cooled p1 and succeed on p2 in 1 try")
            self.assertEqual(mgr._items["rot-1"].route_id, p2["id"])

    def test_test_proxy_failure_quarantines_enabled_proxy_and_update_proxy_clears_last_error_and_metrics(self) -> None:
        mgr, _db, _root = self._make_live_mgr(proxy_mode="always_proxy")
        p1 = mgr.proxies.add_proxies("http://127.0.0.1:8118#ProbeTarget")[0]
        pid = p1["id"]
        mgr.proxies.report_route_success(pid, exit_ip="198.51.100.7", latency_ms=42)

        class _BoomClient:
            def __enter__(self) -> "_BoomClient":
                return self

            def __exit__(self, *args: object) -> None:
                return None

            def get(self, *args: object, **kwargs: object) -> Any:
                raise httpx.ProxyError("502 Bad Gateway")

        with patch("aether_dl.proxy_manager.make_http_client", return_value=_BoomClient()):
            res = mgr.proxies.test_proxy(pid, probe_url="http://example.org/ip")

        self.assertFalse(res["ok"])
        self.assertTrue(res["proxy"]["quarantined"])
        self.assertFalse(res["proxy"]["healthy"])
        self.assertIn("502 Bad Gateway", res["proxy"]["last_error"])
        summary = mgr.proxies.get_summary(mgr.settings)
        self.assertEqual((summary["healthy_proxies"], summary["quarantined_proxies"]), (0, 1))
        with self.assertRaises(NoHealthyProxyError):
            mgr.proxies.select_route(mgr.settings, host_key="1fichier", url="https://1fichier.com/?x")

        # Pure label rename must NOT wipe quarantine or last_error
        renamed = mgr.proxies.update_proxy(pid, {"label": "StillBroken"})
        assert renamed is not None
        self.assertTrue(renamed["quarantined"])
        self.assertIn("502 Bad Gateway", renamed["last_error"])

        # Toggling enabled False -> True clears both quarantine AND last_error
        mgr.proxies.update_proxy(pid, {"enabled": False})
        re_enabled = mgr.proxies.update_proxy(pid, {"enabled": True})
        assert re_enabled is not None
        self.assertFalse(re_enabled["quarantined"])
        self.assertTrue(re_enabled["healthy"])
        self.assertEqual(re_enabled["last_error"], "")

        # Fail probe again, then change endpoint port -> clears quarantine, last_error, AND stale exit metrics
        with patch("aether_dl.proxy_manager.make_http_client", return_value=_BoomClient()):
            mgr.proxies.test_proxy(pid, probe_url="http://example.org/ip")
        repointed = mgr.proxies.update_proxy(pid, {"port": 8119})
        assert repointed is not None
        self.assertFalse(repointed["quarantined"])
        self.assertTrue(repointed["healthy"])
        self.assertEqual(repointed["last_error"], "")
        self.assertEqual(repointed["last_ip"], "")
        self.assertIsNone(repointed["last_latency_ms"])
        self.assertEqual(repointed["last_ok_at"], 0.0)

    def test_remove_delete_file_during_post_download_extraction_deletes_renamed_final_path(self) -> None:
        for mode in ("cancelled_exc", "killed_runtime_err"):
            with self.subTest(mode=mode):
                mgr, db, root = self._make_live_mgr()
                renamed_archive = root / f"postprocessed_{mode}.zip"

                entered_extract = threading.Event()
                release_extract = threading.Event()

                def fake_dl(download_id: str, pause_ev: Any, cancel_ev: Any, **kw: Any) -> Path:
                    # Simulate Content-Disposition or yt-dlp postprocessor producing a filename != initial item.filename
                    renamed_archive.write_bytes(b"PK\x03\x04" + b"\x00" * 64)
                    return renamed_archive

                def fake_extract(
                    archive_path: Path,
                    *,
                    passwords: list[str] | None = None,
                    register_proc: Any = None,
                    unregister_proc: Any = None,
                    cancel_check: Any = None,
                ) -> Path | None:
                    entered_extract.set()
                    release_extract.wait(timeout=5.0)
                    if mode == "cancelled_exc":
                        if cancel_check and cancel_check():
                            raise _DownloadCancelled()
                    else:
                        raise RuntimeError("7z terminated by signal 15")
                    return root / "unpacked"

                with patch.object(mgr, "_download_http", side_effect=fake_dl), patch(
                    "aether_dl.downloader.extract_archive", side_effect=fake_extract
                ), patch("aether_dl.downloader.detect_archive_file_encryption", return_value=False):
                    dl = DownloadItem(
                        url="https://example.org/download?id=42",
                        filename=f"initial_{mode}.bin",
                        save_dir=str(root),
                        auto_extract=True,
                        id=f"ext-race-{mode}",
                    )
                    mgr.enqueue_items([dl])
                    self.assertTrue(entered_extract.wait(timeout=5.0), "worker never entered extraction")
                    self.assertTrue(renamed_archive.exists())

                    mgr.remove(dl.id, delete_file=True)
                    release_extract.set()

                    self.assertTrue(
                        self._wait_until(
                            lambda: (t := mgr._active_threads.get(dl.id)) is None or not t.is_alive(),
                            timeout=5.0,
                        )
                    )

                self.assertFalse(
                    renamed_archive.exists(),
                    f"renamed final_path {renamed_archive.name} was orphaned after mid-extraction remove(delete_file=True)!",
                )
                self.assertEqual(db.get_all_downloads(), [])


if __name__ == "__main__":
    unittest.main()
