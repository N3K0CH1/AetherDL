# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Comprehensive unit and real loopback integration tests for AetherDL v1.6.x proxy core."""

from __future__ import annotations

import base64
import http.server
import ipaddress
import json
import os
import select
import socket
import socketserver
import sqlite3
import struct
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch
from urllib.parse import urlparse

import httpx

from aether_dl.database import Database
from aether_dl.models import (
    VALID_LANGUAGES,
    VALID_PROXY_MODES,
    AppSettings,
    DownloadItem,
    GrabbedItem,
)
from aether_dl.net_utils import (
    is_loopback_url,
    make_http_client,
    normalize_proxy_url,
    probe_http,
)
from aether_dl.proxy_manager import (
    LocalSocksHttpRelay,
    NoHealthyProxyError,
    ProxyManager,
    RouteSpec,
    base_proxy_id,
    ensure_chromium_proxy_endpoint,
    parse_proxy_bulk,
    parse_proxy_line,
    redact_proxy_secrets,
)
from aether_dl.quotas import QUOTA_HOSTS, QuotaTracker, is_ip_scoped_quota_host


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("Socket closed")
        buf.extend(chunk)
    return bytes(buf)


def _bridge_sockets(a: socket.socket, b: socket.socket) -> None:
    a.setblocking(False)
    b.setblocking(False)
    socks = [a, b]
    while len(socks) == 2:
        rdy, _, exc = select.select(socks, [], socks, 10.0)
        if exc or not rdy:
            break
        for s in rdy:
            dst = b if s is a else a
            try:
                data = s.recv(65536)
            except BlockingIOError:
                continue
            except OSError:
                return
            if not data:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                socks.remove(s)
                break
            try:
                dst.setblocking(True)
                dst.settimeout(5.0)
                dst.sendall(data)
                dst.setblocking(False)
            except OSError:
                return
    if len(socks) == 1:
        rem = socks[0]
        dst = b if rem is a else a
        while True:
            rdy, _, exc = select.select([rem], [], [rem], 0.15)
            if exc or not rdy:
                break
            try:
                data = rem.recv(65536)
            except OSError:
                break
            if not data:
                break
            try:
                dst.setblocking(True)
                dst.sendall(data)
                dst.setblocking(False)
            except OSError:
                break


class _ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class _LoopbackSocks5Server:
    """Real RFC 1928 + RFC 1929 loopback SOCKS5 server with synthetic remote DNS resolution."""

    def __init__(
        self,
        *,
        require_auth: bool = False,
        expected_user: str = "",
        expected_pass: str = "",
        accept_any_auth: bool = False,
        dns_overrides: dict[str, str] | None = None,
    ) -> None:
        self.require_auth = require_auth
        self.expected_user = expected_user
        self.expected_pass = expected_pass
        self.accept_any_auth = accept_any_auth
        self.dns_overrides = {k.lower(): v for k, v in (dns_overrides or {}).items()}
        self.lock = threading.Lock()
        self.events: list[dict[str, Any]] = []

        srv_ref = self

        class _Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                srv_ref._serve_client(self.request)

        self._server = _ThreadedTCPServer(("127.0.0.1", 0), _Handler)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        self._thread.start()

    def _serve_client(self, cli: socket.socket) -> None:
        upstream: socket.socket | None = None
        try:
            cli.settimeout(10.0)
            ver, nmethods = _recv_exact(cli, 2)
            if ver != 0x05:
                return
            methods = _recv_exact(cli, nmethods)
            used_user = ""
            used_pass = ""
            if self.require_auth or (self.accept_any_auth and 0x02 in methods):
                if 0x02 not in methods:
                    cli.sendall(b"\x05\xff")
                    return
                cli.sendall(b"\x05\x02")
                aver, ulen = _recv_exact(cli, 2)
                if aver != 0x01:
                    cli.sendall(b"\x01\x01")
                    return
                used_user = _recv_exact(cli, ulen).decode("utf-8", errors="replace")
                plen = _recv_exact(cli, 1)[0]
                used_pass = _recv_exact(cli, plen).decode("utf-8", errors="replace")
                if not self.accept_any_auth and (
                    used_user != self.expected_user or used_pass != self.expected_pass
                ):
                    with self.lock:
                        self.events.append({"auth_ok": False, "user": used_user, "pass": used_pass})
                    cli.sendall(b"\x01\x01")
                    return
                cli.sendall(b"\x01\x00")
            else:
                if 0x00 not in methods:
                    cli.sendall(b"\x05\xff")
                    return
                cli.sendall(b"\x05\x00")

            cver, cmd, _rsv, atyp = _recv_exact(cli, 4)
            if cver != 0x05 or cmd != 0x01:
                cli.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            if atyp == 0x01:
                raw_host = str(ipaddress.IPv4Address(_recv_exact(cli, 4)))
            elif atyp == 0x04:
                raw_host = str(ipaddress.IPv6Address(_recv_exact(cli, 16)))
            elif atyp == 0x03:
                dlen = _recv_exact(cli, 1)[0]
                raw_host = _recv_exact(cli, dlen).decode("ascii", errors="replace")
            else:
                cli.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            t_port = struct.unpack("!H", _recv_exact(cli, 2))[0]

            with self.lock:
                self.events.append(
                    {
                        "auth_ok": True,
                        "user": used_user,
                        "pass": used_pass,
                        "atyp": atyp,
                        "host": raw_host,
                        "port": t_port,
                    }
                )

            connect_host = self.dns_overrides.get(raw_host.lower(), raw_host)
            upstream = socket.create_connection((connect_host, t_port), timeout=5.0)
            cli.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            _bridge_sockets(cli, upstream)
        except Exception:
            try:
                cli.sendall(b"\x05\x01\x00\x01\x00\x00\x00\x00\x00\x00")
            except OSError:
                pass
        finally:
            if upstream is not None:
                try:
                    upstream.close()
                except OSError:
                    pass
            try:
                cli.close()
            except OSError:
                pass

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


class _LoopbackHttpProxyServer:
    """Real loopback HTTP forward + CONNECT proxy supporting Basic Proxy-Authorization."""

    def __init__(
        self,
        *,
        expected_user: str = "",
        expected_pass: str = "",
        dns_overrides: dict[str, str] | None = None,
    ) -> None:
        self.expected_user = expected_user
        self.expected_pass = expected_pass
        self.dns_overrides = {k.lower(): v for k, v in (dns_overrides or {}).items()}
        self.lock = threading.Lock()
        self.events: list[dict[str, Any]] = []

        proxy_ref = self

        class _Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                proxy_ref._serve_client(self.request)

        self._server = _ThreadedTCPServer(("127.0.0.1", 0), _Handler)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        self._thread.start()

    def _check_auth(self, header_lines: list[str]) -> bool:
        if not self.expected_user and not self.expected_pass:
            return True
        expected_b64 = base64.b64encode(f"{self.expected_user}:{self.expected_pass}".encode("utf-8")).decode("ascii")
        for line in header_lines:
            if line.lower().startswith("proxy-authorization:"):
                val = line.split(":", 1)[1].strip()
                if val == f"Basic {expected_b64}":
                    return True
        return False

    def _serve_client(self, cli: socket.socket) -> None:
        upstream: socket.socket | None = None
        try:
            cli.settimeout(10.0)
            buf = bytearray()
            while b"\r\n\r\n" not in buf:
                chunk = cli.recv(8192)
                if not chunk:
                    return
                buf.extend(chunk)
            idx = buf.index(b"\r\n\r\n")
            hdr_text = bytes(buf[:idx]).decode("iso-8859-1", errors="replace")
            rest_body = bytes(buf[idx + 4 :])
            lines = hdr_text.split("\r\n")
            if not self._check_auth(lines[1:]):
                with self.lock:
                    self.events.append({"auth_ok": False})
                cli.sendall(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                    b'Proxy-Authenticate: Basic realm="TestProxy"\r\n'
                    b"Content-Length: 0\r\nConnection: close\r\n\r\n"
                )
                return

            method, target, ver = lines[0].split(" ", 2)
            if method.upper() == "CONNECT":
                host_part, port_s = target.rsplit(":", 1)
                t_host = host_part.strip("[]")
                t_port = int(port_s)
                with self.lock:
                    self.events.append({"auth_ok": True, "method": "CONNECT", "host": t_host, "port": t_port})
                conn_host = self.dns_overrides.get(t_host.lower(), t_host)
                upstream = socket.create_connection((conn_host, t_port), timeout=5.0)
                cli.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                if rest_body:
                    upstream.sendall(rest_body)
                _bridge_sockets(cli, upstream)
                return

            parsed = urlparse(target)
            t_host = parsed.hostname or "127.0.0.1"
            t_port = parsed.port or 80
            path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
            with self.lock:
                self.events.append({"auth_ok": True, "method": method.upper(), "host": t_host, "port": t_port, "path": path})
            conn_host = self.dns_overrides.get(t_host.lower(), t_host)
            upstream = socket.create_connection((conn_host, t_port), timeout=5.0)
            out = [f"{method} {path} {ver}"]
            for hl in lines[1:]:
                if hl.lower().startswith(("proxy-authorization:", "proxy-connection:", "connection:")):
                    continue
                out.append(hl)
            out.append("Connection: close")
            upstream.sendall(("\r\n".join(out) + "\r\n\r\n").encode("iso-8859-1") + rest_body)
            _bridge_sockets(cli, upstream)
        except Exception:
            pass
        finally:
            if upstream is not None:
                try:
                    upstream.close()
                except OSError:
                    pass
            try:
                cli.close()
            except OSError:
                pass

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


class ProxyCoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.blob = b"AetherDL-v1.6.x-Proxy-Payload-" * 512

        class _OriginHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_HEAD(self) -> None:  # noqa: N802
                if self.path == "/archive.bin":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(cls.blob)))
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Content-Disposition", 'attachment; filename="proxied_archive.bin"')
                    self.end_headers()
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_GET(self) -> None:  # noqa: N802
                if self.path.startswith("/ip"):
                    body = json.dumps({"ip": "198.51.100.77"}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/archive.bin":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(cls.blob)))
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Content-Disposition", 'attachment; filename="proxied_archive.bin"')
                    self.end_headers()
                    self.wfile.write(cls.blob)
                    return
                self.send_response(404)
                self.end_headers()

        cls.origin_srv = _ThreadedHTTPServer(("127.0.0.1", 0), _OriginHandler)
        cls.origin_port = int(cls.origin_srv.server_address[1])
        cls.origin_thread = threading.Thread(target=cls.origin_srv.serve_forever, daemon=True)
        cls.origin_thread.start()

        dns_map = {"origin.aether.test": "127.0.0.1"}
        cls.socks_noauth = _LoopbackSocks5Server(require_auth=False, dns_overrides=dns_map)
        cls.socks_auth = _LoopbackSocks5Server(
            require_auth=True,
            expected_user="proxyuser",
            expected_pass="S3cr3t!Pass@99",
            dns_overrides=dns_map,
        )
        cls.socks_rotating = _LoopbackSocks5Server(
            require_auth=True,
            accept_any_auth=True,
            dns_overrides=dns_map,
        )
        cls.http_proxy_auth = _LoopbackHttpProxyServer(
            expected_user="httpuser",
            expected_pass="HttpP@ss#42",
            dns_overrides=dns_map,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.http_proxy_auth.close()
        cls.socks_rotating.close()
        cls.socks_auth.close()
        cls.socks_noauth.close()
        cls.origin_srv.shutdown()
        cls.origin_srv.server_close()

    def test_models_settings_and_route_redaction(self) -> None:
        self.assertEqual(
            VALID_LANGUAGES,
            ("auto", "en", "de", "es", "fr", "pt", "it", "ru", "pl", "tr", "ja", "zh", "ko"),
        )
        self.assertEqual(VALID_PROXY_MODES, ("off", "auto_rotate", "always_proxy"))

        defaults = AppSettings()
        self.assertEqual(defaults.language, "auto")
        self.assertEqual(defaults.proxy_mode, "off")
        self.assertTrue(defaults.proxy_bypass_debrid)
        self.assertTrue(defaults.proxy_capture_affinity)
        self.assertEqual(defaults.proxy_hosts_filter, "")
        self.assertTrue(defaults.capture_auto_advance)
        self.assertFalse(defaults.reconnect_enabled)
        self.assertEqual(defaults.reconnect_command, "")
        self.assertTrue(defaults.reconnect_wait_for_active)

        for code in VALID_LANGUAGES:
            st = AppSettings.from_dict({"language": code.upper()})
            self.assertEqual(st.language, code)
        self.assertEqual(AppSettings.from_dict({"language": "invalid-lang"}).language, "auto")
        self.assertEqual(AppSettings.from_dict({"proxy_mode": "AUTO_ROTATE"}).proxy_mode, "auto_rotate")
        self.assertEqual(AppSettings.from_dict({"proxy_mode": "bogus"}).proxy_mode, "off")

        roundtrip = AppSettings.from_dict(
            AppSettings(
                language="de",
                proxy_mode="always_proxy",
                proxy_bypass_debrid=False,
                proxy_capture_affinity=False,
                proxy_hosts_filter="mega, 1fichier",
                capture_auto_advance=False,
                reconnect_enabled=True,
                reconnect_command="nmcli con up wg0",
                reconnect_wait_for_active=False,
            ).to_dict()
        )
        self.assertEqual(roundtrip.language, "de")
        self.assertEqual(roundtrip.proxy_mode, "always_proxy")
        self.assertFalse(roundtrip.proxy_bypass_debrid)
        self.assertFalse(roundtrip.proxy_capture_affinity)
        self.assertEqual(roundtrip.proxy_hosts_filter, "mega, 1fichier")
        self.assertFalse(roundtrip.capture_auto_advance)
        self.assertTrue(roundtrip.reconnect_enabled)
        self.assertEqual(roundtrip.reconnect_command, "nmcli con up wg0")
        self.assertFalse(roundtrip.reconnect_wait_for_active)

        # DownloadItem & GrabbedItem never leak credentials in route_label
        dl = DownloadItem.from_dict(
            {
                "url": "https://mega.nz/file/abc",
                "filename": "test.zip",
                "save_dir": "/tmp",
                "route_id": "p1",
                "route_label": "socks5h://admin:TopSecret123@10.0.0.1:1080",
            }
        )
        self.assertEqual(dl.route_id, "p1")
        self.assertNotIn("TopSecret123", dl.route_label)
        self.assertNotIn("admin:", dl.route_label)
        self.assertNotIn("TopSecret123", json.dumps(dl.to_dict(for_ui=True)))

        gr = GrabbedItem.from_dict(
            {
                "url": "https://1fichier.com/?xyz",
                "filename": "rom.7z",
                "route_id": "p2#deadbeef",
                "route_label": "http://u:SuperSecret@1.2.3.4:8080",
            }
        )
        self.assertEqual(gr.route_id, "p2#deadbeef")
        self.assertNotIn("SuperSecret", gr.route_label)
        self.assertNotIn("SuperSecret", json.dumps(gr.to_dict(for_ui=True)))

    def test_legacy_sqlite_cooldown_migration_and_composite_routes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "legacy_v150.db"
            future_reset = time.time() + 1800.0
            raw_conn = sqlite3.connect(str(db_path))
            try:
                raw_conn.execute(
                    """
                    CREATE TABLE downloads (
                        id TEXT PRIMARY KEY,
                        url TEXT NOT NULL,
                        resolved_url TEXT NOT NULL DEFAULT '',
                        filename TEXT NOT NULL,
                        package_name TEXT NOT NULL DEFAULT 'Direct Downloads',
                        save_dir TEXT NOT NULL,
                        engine TEXT NOT NULL DEFAULT 'http',
                        format_id TEXT NOT NULL DEFAULT 'best',
                        quality_label TEXT NOT NULL DEFAULT 'Original',
                        category TEXT NOT NULL DEFAULT 'other',
                        thumbnail TEXT NOT NULL DEFAULT '',
                        total_bytes INTEGER NOT NULL DEFAULT 0,
                        downloaded_bytes INTEGER NOT NULL DEFAULT 0,
                        speed_bps REAL NOT NULL DEFAULT 0.0,
                        eta_seconds INTEGER NOT NULL DEFAULT 0,
                        status TEXT NOT NULL DEFAULT 'queued',
                        error TEXT NOT NULL DEFAULT '',
                        chunks_json TEXT NOT NULL DEFAULT '[]',
                        supports_range INTEGER NOT NULL DEFAULT 0,
                        created_at REAL NOT NULL,
                        completed_at REAL,
                        auto_extract INTEGER NOT NULL DEFAULT 1
                    );
                    """
                )
                raw_conn.execute(
                    """
                    CREATE TABLE host_cooldowns (
                        host TEXT PRIMARY KEY,
                        reset_at REAL NOT NULL,
                        reason TEXT NOT NULL DEFAULT '',
                        exact INTEGER NOT NULL DEFAULT 1
                    );
                    """
                )
                raw_conn.execute(
                    "INSERT INTO host_cooldowns (host, reset_at, reason, exact) VALUES (?, ?, ?, ?);",
                    ("mega", future_reset, "Legacy HTTP 509", 1),
                )
                raw_conn.commit()
            finally:
                raw_conn.close()

            db = Database(db_path)
            try:
                # Legacy row migrated to (host_key='mega', route_id='direct')
                cd_direct = db.get_host_cooldown("mega")
                self.assertIsNotNone(cd_direct)
                assert cd_direct is not None
                self.assertEqual(cd_direct["route_id"], "direct")
                self.assertAlmostEqual(cd_direct["reset_at"], future_reset, places=2)
                self.assertEqual(cd_direct["reason"], "Legacy HTTP 509")

                # Add distinct route cooldowns on the same host_key without collision
                db.set_host_cooldown("mega", future_reset + 600.0, "Proxy 1 limit", exact=True, route_id="proxy_a")
                db.set_host_cooldown("mega", future_reset + 1200.0, "Proxy 2 limit", exact=False, route_id="proxy_b")
                all_routes = db.get_all_host_route_cooldowns()
                self.assertEqual(len(all_routes), 3)
                self.assertEqual({r["route_id"] for r in all_routes}, {"direct", "proxy_a", "proxy_b"})

                # Legacy get_all_host_cooldowns() prefers 'direct'
                compat_map = db.get_all_host_cooldowns()
                self.assertAlmostEqual(float(compat_map["mega"]["reset_at"]), future_reset, places=2)

                # Clear only 'direct' -> proxy_a and proxy_b remain intact
                db.clear_host_cooldown("mega", route_id="direct")
                self.assertIsNone(db.get_host_cooldown("mega", route_id="direct"))
                self.assertIsNotNone(db.get_host_cooldown("mega", route_id="proxy_a"))

                # Clear None -> removes all routes for 'mega'
                db.clear_host_cooldown("mega", route_id=None)
                self.assertEqual(db.get_all_host_route_cooldowns(), [])

                # Persist DownloadItem route_id & route_label across migrated downloads table
                it = DownloadItem(
                    url="https://1fichier.com/?a",
                    filename="migrated.bin",
                    save_dir=tmp,
                    route_id="proxy_a",
                    route_label="SOCKS5 127.0.0.1:1080",
                )
                db.upsert_download(it)
                loaded = db.get_all_downloads()
                self.assertEqual(len(loaded), 1)
                self.assertEqual(loaded[0].route_id, "proxy_a")
                self.assertEqual(loaded[0].route_label, "SOCKS5 127.0.0.1:1080")
            finally:
                db.close()

    def test_quotas_scope_classification_and_earliest_route_cooldown(self) -> None:
        expected_global = {"gdrive", "dropbox", "yandex", "pcloud", "swisstransfer", "box"}
        expected_ip = {
            "mega", "pixeldrain", "1fichier", "gofile", "krakenfiles",
            "buzzheavier", "mediafire", "workupload", "rapidgator", "sendcm", "datanodes",
        }
        self.assertEqual(set(QUOTA_HOSTS.keys()), expected_global | expected_ip)
        for hk in expected_global:
            self.assertEqual(QUOTA_HOSTS[hk]["quota_scope"], "global")
            self.assertFalse(is_ip_scoped_quota_host(hk))
        for hk in expected_ip:
            self.assertEqual(QUOTA_HOSTS[hk]["quota_scope"], "ip")
            self.assertTrue(is_ip_scoped_quota_host(hk))

        self.assertFalse(is_ip_scoped_quota_host("", "https://drive.google.com/file/d/123/view"))
        self.assertFalse(is_ip_scoped_quota_host("", "https://www.dropbox.com/s/abc/file.zip"))
        self.assertTrue(is_ip_scoped_quota_host("", "https://mega.nz/file/abc#key"))
        self.assertTrue(is_ip_scoped_quota_host("", "https://katfile.com/xyz/archive.rar"))

        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "qt.db")
            try:
                qt = QuotaTracker(db)
                t_direct = qt.set_cooldown("1fichier", 900, "Wait 15m", route_id="direct")
                self.assertGreater(qt.get_active_cooldown("1fichier", "direct"), time.time() + 800)
                self.assertEqual(qt.get_active_cooldown("1fichier", "p1"), 0.0)

                # p1 is free -> earliest cooldown across ['direct', 'p1'] is 0.0!
                self.assertEqual(qt.get_earliest_cooldown("1fichier", ["direct", "p1"]), 0.0)

                # Now p1 also enters a shorter cooldown -> earliest cooldown is p1's reset_at!
                t_p1 = qt.set_cooldown("1fichier", 120, "Wait 2m", route_id="p1")
                earliest = qt.get_earliest_cooldown("1fichier", ["direct", "p1"])
                self.assertAlmostEqual(earliest, t_p1, places=2)
                self.assertLess(earliest, t_direct)

                snap = qt.get_snapshot()
                row_1f = next(h for h in snap["hosts"] if h["host"] == "1fichier")
                self.assertEqual(row_1f["quota_scope"], "ip")
                self.assertEqual([rc["route_id"] for rc in row_1f["route_cooldowns"]], ["direct", "p1"])
                row_gd = next(h for h in snap["hosts"] if h["host"] == "gdrive")
                self.assertEqual(row_gd["quota_scope"], "global")
            finally:
                db.close()

    def test_net_utils_loopback_bypass_remote_dns_and_probe_http(self) -> None:
        self.assertTrue(is_loopback_url("http://127.0.0.1:6800/jsonrpc"))
        self.assertTrue(is_loopback_url("http://127.0.0.53:8080/test"))
        self.assertTrue(is_loopback_url("http://[::1]:9091/transmission/rpc"))
        self.assertTrue(is_loopback_url("http://localhost:8000/file.bin"))
        self.assertFalse(is_loopback_url("https://origin.aether.test/archive.bin"))
        self.assertFalse(is_loopback_url(""))

        self.assertIsNone(normalize_proxy_url(None))
        self.assertIsNone(normalize_proxy_url("   "))
        self.assertEqual(normalize_proxy_url("socks5://127.0.0.1:9050"), "socks5h://127.0.0.1:9050")
        self.assertEqual(normalize_proxy_url("SOCKS5://u:p@127.0.0.1:1080"), "socks5h://u:p@127.0.0.1:1080")
        self.assertEqual(normalize_proxy_url("http://127.0.0.1:8080"), "http://127.0.0.1:8080")

        # 1. Loopback target MUST bypass both explicit dead proxy_url AND poisonous HTTP_PROXY env!
        dead_proxy = "socks5h://127.0.0.1:1"
        loopback_target = f"http://127.0.0.1:{self.origin_port}/archive.bin"
        with patch.dict(os.environ, {"HTTP_PROXY": dead_proxy, "ALL_PROXY": dead_proxy}):
            info_local = probe_http(loopback_target, proxy_url=dead_proxy)
            self.assertEqual(info_local["status_code"], 200)
            self.assertEqual(info_local["content_length"], len(self.blob))
            self.assertEqual(info_local["filename"], "proxied_archive.bin")

        # 2. Non-loopback synthetic domain ('origin.aether.test') resolves REMOTELY via socks5:// -> socks5h://
        remote_url = f"http://origin.aether.test:{self.origin_port}/archive.bin"
        before_cnt = len(self.socks_auth.events)
        socks_raw_url = f"socks5://proxyuser:S3cr3t!Pass%4099@127.0.0.1:{self.socks_auth.port}"
        info_socks = probe_http(
            remote_url,
            extra_headers={"Cookie": "sid=abc123"},
            proxy_url=socks_raw_url,
        )
        self.assertEqual(info_socks["status_code"], 200)
        self.assertEqual(info_socks["content_length"], len(self.blob))
        new_events = self.socks_auth.events[before_cnt:]
        self.assertGreaterEqual(len(new_events), 1)
        self.assertTrue(new_events[-1]["auth_ok"])
        self.assertEqual(new_events[-1]["atyp"], 0x03)  # Domain resolved remotely on SOCKS5 server!
        self.assertEqual(new_events[-1]["host"], "origin.aether.test")

        # 3. Authenticated HTTP proxy via make_http_client
        http_proxy_url = f"http://httpuser:HttpP%40ss%2342@127.0.0.1:{self.http_proxy_auth.port}"
        with make_http_client(proxy_url=http_proxy_url, target_url=remote_url, timeout=5.0) as cli:
            r = cli.get(remote_url)
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.content, self.blob)

    def test_local_socks_http_relay_http_and_connect_tunneling(self) -> None:
        # Authenticated SOCKS5 route -> ensure_chromium_proxy_endpoint starts local 127.0.0.1 HTTP relay
        auth_socks_route = RouteSpec(
            route_id="s1",
            label="Auth SOCKS",
            proxy_url=f"socks5h://proxyuser:S3cr3t!Pass%4099@127.0.0.1:{self.socks_auth.port}",
            redacted_url=f"socks5h://127.0.0.1:{self.socks_auth.port}",
            is_direct=False,
            scheme="socks5h",
            host="127.0.0.1",
            port=self.socks_auth.port,
            username="proxyuser",
            password="S3cr3t!Pass@99",
        )
        proxy_arg, c_user, c_pass = ensure_chromium_proxy_endpoint(auth_socks_route)
        self.assertTrue(proxy_arg.startswith("http://127.0.0.1:"))
        self.assertEqual(c_user, "")
        self.assertEqual(c_pass, "")

        # 1. Plain HTTP GET through the local HTTP relay -> tunnels via RFC 1929 SOCKS5 with remote DNS
        remote_url = f"http://origin.aether.test:{self.origin_port}/archive.bin"
        with httpx.Client(proxy=proxy_arg, trust_env=False, timeout=5.0) as cli:
            resp = cli.get(remote_url)
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.content, self.blob)

        # 2. Explicit HTTP CONNECT tunnel through the local HTTP relay (exact flow Chromium uses for HTTPS!)
        relay_port = int(urlparse(proxy_arg).port or 0)
        with socket.create_connection(("127.0.0.1", relay_port), timeout=5.0) as s:
            s.sendall(
                f"CONNECT origin.aether.test:{self.origin_port} HTTP/1.1\r\n"
                f"Host: origin.aether.test:{self.origin_port}\r\n\r\n".encode("ascii")
            )
            hdr = bytearray()
            while b"\r\n\r\n" not in hdr:
                hdr.extend(s.recv(4096))
            self.assertIn(b"200 Connection Established", bytes(hdr))
            s.sendall(
                b"GET /ip HTTP/1.1\r\nHost: origin.aether.test\r\nConnection: close\r\n\r\n"
            )
            raw_resp = bytearray()
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                raw_resp.extend(chunk)
            self.assertIn(b"198.51.100.77", bytes(raw_resp))

        # 3. Wrong SOCKS5 password returns clean 502 Bad Gateway with zero credential leak
        bad_relay = LocalSocksHttpRelay(
            "127.0.0.1",
            self.socks_auth.port,
            username="proxyuser",
            password="WrongPasswordSecret!",
        )
        try:
            with httpx.Client(proxy=bad_relay.proxy_url, trust_env=False, timeout=5.0) as cli:
                bad_resp = cli.get(remote_url)
                self.assertEqual(bad_resp.status_code, 502)
                self.assertNotIn("WrongPasswordSecret!", bad_resp.text)
        finally:
            bad_relay.close()
            self.assertTrue(bad_relay.is_closed)

        # 4. Unauthenticated SOCKS5 & HTTP-auth Chromium endpoint shapes
        noauth_socks_route = RouteSpec(
            route_id="s2",
            label="Tor",
            proxy_url=f"socks5h://127.0.0.1:{self.socks_noauth.port}",
            redacted_url=f"socks5h://127.0.0.1:{self.socks_noauth.port}",
            is_direct=False,
            scheme="socks5h",
            host="127.0.0.1",
            port=self.socks_noauth.port,
        )
        # Unauthenticated SOCKS5 is ALSO served via the local HTTP CONNECT relay so Chromium never resolves DNS locally
        noauth_ep, noauth_u, noauth_p = ensure_chromium_proxy_endpoint(noauth_socks_route)
        self.assertTrue(noauth_ep.startswith("http://127.0.0.1:"))
        self.assertNotEqual(int(urlparse(noauth_ep).port or 0), self.socks_noauth.port)
        self.assertEqual((noauth_u, noauth_p), ("", ""))
        http_route = RouteSpec(
            route_id="h1",
            label="HTTP",
            proxy_url=f"http://u:p@127.0.0.1:{self.http_proxy_auth.port}",
            redacted_url=f"http://127.0.0.1:{self.http_proxy_auth.port}",
            is_direct=False,
            scheme="http",
            host="127.0.0.1",
            port=self.http_proxy_auth.port,
            username="u",
            password="p",
        )
        self.assertEqual(
            ensure_chromium_proxy_endpoint(http_route),
            (f"http://127.0.0.1:{self.http_proxy_auth.port}", "u", "p"),
        )
        self.assertEqual(ensure_chromium_proxy_endpoint(RouteSpec.direct()), ("", "", ""))

    def test_proxy_parsers_presets_routing_rotation_quarantine_and_probing(self) -> None:
        # Parser formats & port-based defaults
        p_tor = parse_proxy_line("127.0.0.1:9050")
        assert p_tor is not None
        self.assertEqual(p_tor["scheme"], "socks5h")
        self.assertTrue(p_tor["tor_isolate"])

        p_s5 = parse_proxy_line("10.0.0.2:1080")
        assert p_s5 is not None
        self.assertEqual(p_s5["scheme"], "socks5h")
        self.assertFalse(p_s5["tor_isolate"])

        p_colon = parse_proxy_line("gate.proxy.example:8080:acct-{session}:MyS3cr3t:WithColon")
        assert p_colon is not None
        self.assertEqual(p_colon["scheme"], "http")
        self.assertEqual(p_colon["host"], "gate.proxy.example")
        self.assertEqual(p_colon["port"], 8080)
        self.assertEqual(p_colon["username"], "acct-{session}")
        self.assertEqual(p_colon["password"], "MyS3cr3t:WithColon")
        self.assertNotIn("MyS3cr3t", p_colon["label"])

        p_at = parse_proxy_line("alice:wonder@192.0.2.10:1080 # Fast Node")
        assert p_at is not None
        self.assertEqual(p_at["scheme"], "socks5h")
        self.assertEqual(p_at["username"], "alice")
        self.assertEqual(p_at["password"], "wonder")
        self.assertEqual(p_at["label"], "Fast Node")

        bulk = parse_proxy_bulk(
            "# comment line\n"
            f"socks5://127.0.0.1:{self.socks_noauth.port}\n"
            f"http://httpuser:HttpP%40ss%2342@127.0.0.1:{self.http_proxy_auth.port}\n"
        )
        self.assertEqual(len(bulk), 2)

        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "pm.db")
            qt = QuotaTracker(db)
            pm = ProxyManager(db, qt, max_rotating_attempts_per_proxy=3)
            try:
                added = pm.add_proxies(
                    f"socks5://127.0.0.1:{self.socks_noauth.port}\n"
                    f"http://httpuser:HttpP%40ss%2342@127.0.0.1:{self.http_proxy_auth.port}\n"
                )
                self.assertEqual(len(added), 2)
                p1_id = added[0]["id"]
                p2_id = added[1]["id"]

                # UI listing MUST redact passwords
                ui_dump = json.dumps(pm.list_proxies(for_ui=True))
                self.assertNotIn("HttpP@ss#42", ui_dump)
                self.assertNotIn("HttpP%40ss%2342", ui_dump)

                # Live test_all_proxies against local loopback origin IP endpoint
                probe_ep = f"http://origin.aether.test:{self.origin_port}/ip"
                results = pm.test_all_proxies(timeout=5.0, probe_url=probe_ep)
                self.assertEqual(len(results), 2)
                self.assertTrue(all(r["ok"] for r in results), results)
                self.assertTrue(all(r["ip"] == "198.51.100.77" for r in results))
                self.assertTrue(all((r["latency_ms"] or 0) >= 1 for r in results))

                # Bypasses: off mode, loopback URL, Debrid, global-quota host, host filter mismatch
                st_auto = AppSettings(proxy_mode="auto_rotate")
                self.assertTrue(pm.select_route(AppSettings(proxy_mode="off"), host_key="mega").is_direct)
                self.assertTrue(
                    pm.select_route(
                        AppSettings(proxy_mode="always_proxy"),
                        url="http://127.0.0.1:8080/local.bin",
                    ).is_direct
                )
                self.assertTrue(
                    pm.select_route(
                        AppSettings(proxy_mode="always_proxy", proxy_bypass_debrid=True),
                        url="https://real-debrid.com/d/xyz",
                        is_debrid=True,
                    ).is_direct
                )
                debrid_proxied = pm.select_route(
                    AppSettings(proxy_mode="always_proxy", proxy_bypass_debrid=False),
                    url="https://real-debrid.com/d/xyz",
                    is_debrid=True,
                )
                self.assertFalse(debrid_proxied.is_direct)
                self.assertEqual(debrid_proxied.route_id, p1_id)

                # Google Drive has global cap -> bypassed in auto_rotate even when direct is excluded!
                self.assertTrue(
                    pm.select_route(
                        st_auto,
                        host_key="gdrive",
                        url="https://drive.google.com/file/d/1/view",
                        exclude_routes={"direct"},
                    ).is_direct
                )
                # Host filter mismatch -> bypasses to direct
                self.assertTrue(
                    pm.select_route(
                        AppSettings(proxy_mode="always_proxy", proxy_hosts_filter="1fichier"),
                        host_key="mega",
                        url="https://mega.nz/file/abc#k",
                    ).is_direct
                )

                # auto_rotate: prefers 'direct' first; on cooldown picks LRU (p2_id, since p1_id was used above), then p1_id
                r0 = pm.select_route(st_auto, host_key="mega", url="https://mega.nz/file/abc#k")
                self.assertTrue(r0.is_direct)

                qt.set_cooldown("mega", 600, "HTTP 509", route_id="direct")
                r1 = pm.select_route(st_auto, host_key="mega", url="https://mega.nz/file/abc#k")
                self.assertFalse(r1.is_direct)
                self.assertEqual(r1.route_id, p2_id)
                self.assertNotIn("HttpP@ss#42", repr(r1))

                qt.set_cooldown("mega", 600, "HTTP 509 on p2", route_id=p2_id)
                r2 = pm.select_route(st_auto, host_key="mega", url="https://mega.nz/file/abc#k")
                self.assertEqual(r2.route_id, p1_id)

                qt.clear_cooldown("mega")

                # always_proxy: round-robins cleanly across healthy proxies + preferred_route_id affinity
                st_always = AppSettings(proxy_mode="always_proxy")
                seq = [pm.select_route(st_always, host_key="1fichier").route_id for _ in range(4)]
                self.assertEqual(set(seq), {p1_id, p2_id})
                self.assertEqual(seq[0], seq[2])
                self.assertEqual(seq[1], seq[3])
                self.assertNotEqual(seq[0], seq[1])
                sticky = pm.select_route(st_always, host_key="1fichier", preferred_route_id=p2_id)
                self.assertEqual(sticky.route_id, p2_id)

                # Quarantine backoff: 120s -> 300s -> 900s, skipped by select_route, cleared on success
                pm.report_route_failure(p1_id, "ConnectError http://httpuser:HttpP@ss#42@127.0.0.1:9999")
                rem1 = pm.get_quarantine_remaining(p1_id)
                self.assertTrue(110.0 <= rem1 <= 121.0)
                pm.report_route_failure(p1_id, "strike 2")
                rem2 = pm.get_quarantine_remaining(p1_id)
                self.assertTrue(290.0 <= rem2 <= 301.0)
                pm.report_route_failure(p1_id, "strike 3")
                rem3 = pm.get_quarantine_remaining(p1_id)
                self.assertTrue(890.0 <= rem3 <= 901.0)

                summary = pm.get_summary(st_always)
                self.assertEqual(summary["total_proxies"], 2)
                self.assertEqual(summary["healthy_proxies"], 1)
                self.assertEqual(summary["quarantined_proxies"], 1)

                # Only p2_id is healthy now; if p2_id is also excluded and allow_direct_fallback=False -> raises
                with self.assertRaises(NoHealthyProxyError):
                    pm.select_route(
                        st_always,
                        host_key="1fichier",
                        exclude_routes={p2_id},
                        allow_direct_fallback=False,
                    )

                pm.report_route_success(p1_id)
                self.assertFalse(pm.is_quarantined(p1_id))

                # Rotating {session} & tor_isolate token rotation + sticky affinity + bounded attempts
                pm.clear_proxies()
                rot = pm.add_proxies(
                    f"socks5h://sess-{{session}}:pw-{{rand}}@127.0.0.1:{self.socks_rotating.port}"
                )[0]
                rot_id = rot["id"]
                t1 = pm.select_route(st_always, host_key="1fichier")
                t2 = pm.select_route(st_always, host_key="1fichier", exclude_routes={t1.route_id})
                self.assertNotEqual(t1.route_id, t2.route_id)
                self.assertEqual(base_proxy_id(t1.route_id), rot_id)
                self.assertTrue(t1.username.startswith("sess-"))
                self.assertNotEqual(t1.username, t2.username)

                # Sticky capture affinity preserves the exact token, username, password & proxy_url!
                t1_again = pm.select_route(st_always, host_key="1fichier", preferred_route_id=t1.route_id)
                self.assertEqual(t1_again.route_id, t1.route_id)
                self.assertEqual(t1_again.username, t1.username)
                self.assertEqual(t1_again.password, t1.password)
                self.assertEqual(t1_again.proxy_url, t1.proxy_url)

                # Bounded at max_rotating_attempts_per_proxy=3
                t3 = pm.select_route(
                    st_always,
                    host_key="1fichier",
                    exclude_routes={t1.route_id, t2.route_id},
                )
                self.assertTrue(
                    pm.has_alternate_route(st_always, "1fichier", {t1.route_id, t2.route_id})
                )
                self.assertFalse(
                    pm.has_alternate_route(
                        st_always,
                        "1fichier",
                        {t1.route_id, t2.route_id, t3.route_id},
                    )
                )

                # Presets check
                tor_p = pm.add_preset("tor_local")
                self.assertEqual(tor_p["port"], 9050)
                self.assertTrue(tor_p["tor_isolate"])
                wg_p = pm.add_preset("mullvad_wg")
                self.assertEqual(wg_p["host"], "10.64.0.1")
            finally:
                pm.shutdown()
                db.close()

    def test_redact_proxy_secrets_thoroughly(self) -> None:
        raw = (
            "Failed connecting via socks5h://user1:Ultra@Secret99@10.20.30.40:1080 "
            "and fallback 198.51.100.5:8080:myuser:SecondSecret! "
            "raw pw=Ultra@Secret99 encoded=SecondSecret%21"
        )
        cleaned = redact_proxy_secrets(raw, ["Ultra%40Secret99", "SecondSecret!"])
        self.assertNotIn("Ultra@Secret99", cleaned)
        self.assertNotIn("Secret99", cleaned)
        self.assertNotIn("SecondSecret!", cleaned)
        self.assertNotIn("SecondSecret%21", cleaned)
        self.assertNotIn("user1:", cleaned)
        self.assertIn("[REDACTED]", cleaned)

    def test_verifier_pass1_edge_cases(self) -> None:
        from aether_dl.proxy_manager import _GLOBAL_RELAYS

        # 1. '#' inside passwords in URL and 4-tuple formats must NEVER truncate password or leak to label
        p_hash_url = parse_proxy_line("http://user:Pass#42@127.0.0.1:8080")
        self.assertIsNotNone(p_hash_url)
        assert p_hash_url is not None
        self.assertEqual(p_hash_url["username"], "user")
        self.assertEqual(p_hash_url["password"], "Pass#42")
        self.assertNotIn("42", p_hash_url["label"])
        self.assertNotIn("Pass", p_hash_url["label"])

        p_hash_url_frag = parse_proxy_line("http://user:Pass#42@127.0.0.1:8080#EdgeNode")
        assert p_hash_url_frag is not None
        self.assertEqual(p_hash_url_frag["password"], "Pass#42")
        self.assertEqual(p_hash_url_frag["label"], "EdgeNode")

        p_hash_4tuple = parse_proxy_line("http://127.0.0.1:8080:user:MyPass#Secret")
        self.assertIsNotNone(p_hash_4tuple)
        assert p_hash_4tuple is not None
        self.assertEqual(p_hash_4tuple["username"], "user")
        self.assertEqual(p_hash_4tuple["password"], "MyPass#Secret")
        self.assertNotIn("Secret", p_hash_4tuple["label"])
        self.assertNotIn("MyPass", p_hash_4tuple["label"])

        # 2. update_proxy host/port mutation closes relays on OLD (host, port) in both instance & global registries
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "edge.db")
            qt = QuotaTracker(db)
            pm = ProxyManager(db, qt)
            try:
                rec = pm.add_proxies(
                    f"socks5h://proxyuser:S3cr3t!Pass@99@127.0.0.1:{self.socks_auth.port}"
                )[0]
                pid = rec["id"]
                st_always = AppSettings(proxy_mode="always_proxy")
                route = pm.select_route(st_always, host_key="mega")
                ep_inst, _, _ = pm.ensure_chromium_proxy_endpoint(route)
                ep_glob, _, _ = ensure_chromium_proxy_endpoint(route)
                inst_relay_port = int(urlparse(ep_inst).port or 0)
                glob_relay_port = int(urlparse(ep_glob).port or 0)
                self.assertGreater(inst_relay_port, 0)
                self.assertGreater(glob_relay_port, 0)

                pm.update_proxy(pid, {"port": self.socks_noauth.port})
                self.assertEqual(len(pm._relays), 0)
                self.assertFalse(
                    any(int(k[1]) == self.socks_auth.port for k in _GLOBAL_RELAYS),
                )
                with self.assertRaises(OSError):
                    socket.create_connection(("127.0.0.1", inst_relay_port), timeout=0.5).close()
                with self.assertRaises(OSError):
                    socket.create_connection(("127.0.0.1", glob_relay_port), timeout=0.5).close()

                # 3. candidate_route_ids & has_alternate_route honor proxy_hosts_filter even when host_key == ""
                st_filt = AppSettings(proxy_mode="always_proxy", proxy_hosts_filter="1fichier")
                self.assertEqual(pm.candidate_route_ids(st_filt, ""), ["direct"])
                self.assertFalse(pm.has_alternate_route(st_filt, "", {"direct"}))
                self.assertFalse(pm.has_alternate_route(st_filt, "", set()))
                self.assertEqual(
                    pm.candidate_route_ids(st_always, "mega", url="http://127.0.0.1:8080/a.bin"),
                    ["direct"],
                )
                self.assertFalse(
                    pm.has_alternate_route(st_always, "mega", {"direct"}, url="http://127.0.0.1:8080/a.bin")
                )
                self.assertEqual(
                    pm.candidate_route_ids(st_always, "mega", is_debrid=True),
                    ["direct"],
                )
                self.assertFalse(
                    pm.has_alternate_route(st_always, "mega", {"direct"}, is_debrid=True)
                )
            finally:
                pm.shutdown()
                db.close()

        # 4a. route_label forced to "" whenever route_id == "direct", and 4-tuple credentials scrubbed
        dl_direct = DownloadItem(
            url="https://example.com/a.bin",
            filename="a.bin",
            save_dir="/tmp",
            route_id="direct",
            route_label="Stale Label",
        )
        self.assertEqual(dl_direct.to_dict(for_ui=True)["route_label"], "")
        gr_direct = GrabbedItem(
            url="https://example.com/a.bin",
            filename="a.bin",
            route_id="direct",
            route_label="Stale Label",
        )
        self.assertEqual(gr_direct.to_dict(for_ui=True)["route_label"], "")

        dl_4tuple = DownloadItem.from_dict(
            {
                "url": "https://example.com/a.bin",
                "filename": "a.bin",
                "save_dir": "/tmp",
                "route_id": "p9",
                "route_label": "198.51.100.9:1080:myuser:My4TupleSecret",
            }
        )
        self.assertNotIn("My4TupleSecret", dl_4tuple.route_label)
        self.assertNotIn("myuser", dl_4tuple.route_label)
        self.assertEqual(dl_4tuple.route_label, "198.51.100.9:1080")

        # 4b. probe_http guards real httpx.Client reuse:
        # - proxied client must NOT probe loopback URL
        # - unproxied client must NOT bypass explicit proxy_url on remote URL
        loop_url = f"http://127.0.0.1:{self.origin_port}/archive.bin"
        remote_url = f"http://origin.aether.test:{self.origin_port}/archive.bin"
        with httpx.Client(proxy="socks5h://127.0.0.1:1", trust_env=False, timeout=2.0) as dead_proxied_cli:
            info_lb = probe_http(loop_url, client=dead_proxied_cli)
            self.assertEqual(info_lb["status_code"], 200)

        before_ev = len(self.socks_noauth.events)
        with httpx.Client(trust_env=False, timeout=2.0) as plain_cli:
            info_rem = probe_http(
                remote_url,
                client=plain_cli,
                proxy_url=f"socks5h://127.0.0.1:{self.socks_noauth.port}",
            )
            self.assertEqual(info_rem["status_code"], 200)
        self.assertGreater(len(self.socks_noauth.events), before_ev)

    def test_qc_backend_pass1_always_proxy_no_direct_leak_sticky_preferred_and_debrid_bypass(self) -> None:
        from aether_dl.host_resolvers import resolve_file_host
        from aether_dl.link_analyzer import analyze_url

        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "qc_pass1.db")
            qt = QuotaTracker(db)
            pm = ProxyManager(db, qt)
            try:
                st_always = AppSettings(proxy_mode="always_proxy")
                st_auto = AppSettings(proxy_mode="auto_rotate")

                # 1. always_proxy with 0 proxies raises NoHealthyProxyError by default (never leaks Direct IP)
                self.assertEqual(pm.candidate_route_ids(st_always, "1fichier"), [])
                with self.assertRaises(NoHealthyProxyError):
                    pm.select_route(st_always, host_key="1fichier", url="https://1fichier.com/?a")
                with self.assertRaises(NoHealthyProxyError):
                    pm.select_route(
                        st_always,
                        host_key="1fichier",
                        url="https://1fichier.com/?a",
                        preferred_route_id="deleted_id",
                    )

                # Explicit bypasses (loopback, proxy_bypass_debrid=True, hosts filter) still return direct
                self.assertTrue(pm.select_route(st_always, url="http://127.0.0.1:8080/f.bin").is_direct)
                self.assertTrue(
                    pm.select_route(st_always, host_key="rapidgator", is_debrid=True).is_direct
                )
                self.assertTrue(
                    pm.select_route(
                        AppSettings(proxy_mode="always_proxy", proxy_hosts_filter="mega"),
                        host_key="1fichier",
                        url="https://1fichier.com/?a",
                    ).is_direct
                )

                # 2. sticky_preferred=True honors captured route even on global-quota hosts or sibling cooldowns
                rot = pm.add_proxies(
                    f"socks5h://sess-{{session}}:pw-{{rand}}@127.0.0.1:{self.socks_rotating.port}"
                )[0]
                rot_id = rot["id"]
                minted = pm.select_route(st_always, host_key="1fichier")
                qt.set_cooldown("1fichier", 1800, "Sibling cooldown on direct", route_id="direct")
                qt.set_cooldown("1fichier", 1800, "Sibling cooldown on tok", route_id=minted.route_id)

                # Captured on 'direct' in auto_rotate stays on 'direct' despite sibling cooldown
                cap_direct = pm.select_route(
                    st_auto,
                    host_key="1fichier",
                    url="https://1fichier.com/?cap",
                    preferred_route_id="direct",
                    sticky_preferred=True,
                )
                self.assertTrue(cap_direct.is_direct)

                # Captured on rotating proxy stays on exact rotating session even on global-quota gdrive & cooldown
                cap_gdrive = pm.select_route(
                    st_auto,
                    host_key="gdrive",
                    url="https://drive.google.com/file/d/123/view",
                    preferred_route_id=minted.route_id,
                    sticky_preferred=True,
                )
                self.assertEqual(cap_gdrive.route_id, minted.route_id)
                self.assertEqual(cap_gdrive.username, minted.username)
                self.assertEqual(cap_gdrive.password, minted.password)
                self.assertEqual(cap_gdrive.proxy_url, minted.proxy_url)

                cap_cooled = pm.select_route(
                    st_always,
                    host_key="1fichier",
                    url="https://1fichier.com/?cap",
                    preferred_route_id=minted.route_id,
                    sticky_preferred=True,
                )
                self.assertEqual(cap_cooled.route_id, minted.route_id)
                self.assertEqual(cap_cooled.proxy_url, minted.proxy_url)

                # If preferred proxy is disabled/deleted, sticky_preferred falls through cleanly
                pm.update_proxy(rot_id, {"enabled": False})
                with self.assertRaises(NoHealthyProxyError):
                    pm.select_route(
                        st_always,
                        host_key="1fichier",
                        preferred_route_id=minted.route_id,
                        sticky_preferred=True,
                    )
            finally:
                pm.shutdown()
                db.close()

        # 3. resolve_file_host & analyze_url forward proxy_url to Debrid ONLY when proxy_bypass_debrid=False
        deb_calls: list[tuple[str, str | None]] = []

        def _fake_unrestrict(prov: str, key: str, u: str, *, proxy_url: str | None = None) -> GrabbedItem:
            deb_calls.append(("unrestrict", proxy_url))
            return GrabbedItem(
                url=u,
                resolved_url="https://cdn.debrid.example/file.bin",
                filename="file.bin",
                size_bytes=1024,
                speed_tier="debrid",
                status="ready",
            )

        def _fake_is_supported(u: str, prov: str, key: str = "", *, proxy_url: str | None = None) -> bool:
            deb_calls.append(("supported", proxy_url))
            return True

        px = "socks5h://u:p@127.0.0.1:1080"
        with patch("aether_dl.host_resolvers.unrestrict_link", side_effect=_fake_unrestrict):
            resolve_file_host(
                "https://rapidgator.net/file/1/a.zip",
                debrid_provider="realdebrid",
                debrid_api_key="k",
                proxy_url=px,
                proxy_bypass_debrid=True,
            )
            resolve_file_host(
                "https://rapidgator.net/file/1/a.zip",
                debrid_provider="realdebrid",
                debrid_api_key="k",
                proxy_url=px,
                proxy_bypass_debrid=False,
            )
        self.assertEqual(deb_calls, [("unrestrict", None), ("unrestrict", px)])

        deb_calls.clear()
        with (
            patch("aether_dl.link_analyzer.is_debrid_supported_host", side_effect=_fake_is_supported),
            patch("aether_dl.link_analyzer.unrestrict_link", side_effect=_fake_unrestrict),
            patch(
                "aether_dl.link_analyzer._call_probe_http",
                return_value={
                    "status_code": 200,
                    "is_html": True,
                    "is_attachment": False,
                    "content_type": "text/html",
                    "content_length": 100,
                    "supports_range": False,
                    "resolved_url": "https://xfileshare.example/f123.html",
                    "filename": "f123.html",
                },
            ),
            patch("aether_dl.link_analyzer.unwrap_redirect_chain", side_effect=lambda u, **_k: (u, False)),
        ):
            analyze_url(
                "https://xfileshare.example/f123.html",
                debrid_provider="realdebrid",
                debrid_api_key="k",
                proxy_url=px,
                proxy_bypass_debrid=True,
            )
            analyze_url(
                "https://xfileshare.example/f123.html",
                debrid_provider="realdebrid",
                debrid_api_key="k",
                proxy_url=px,
                proxy_bypass_debrid=False,
            )
        self.assertEqual(
            deb_calls,
            [
                ("supported", None),
                ("unrestrict", None),
                ("supported", px),
                ("unrestrict", px),
            ],
        )


if __name__ == "__main__":
    unittest.main()
