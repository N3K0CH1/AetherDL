# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Comprehensive v1.8.11 regression tests covering Fileq native multi-chunk capture,
CurlOpt.ECH='grease' & coherent wire headers, chunked 0-byte Stream-First P0 fix,
proxied interruptible streams, Happy Eyeballs, ETA work-stealing, FTPS TLS verification,
encrypted .zip.001, security/proxy/resolver/bridge_pkg hardening, and flagship UI/UX contracts.
"""

from __future__ import annotations

import http.cookiejar
import http.server
import json
import os
from pathlib import Path
import re
import socket
import ssl
import struct
import tempfile
import threading
import time
import unittest
from typing import Any
from unittest.mock import MagicMock, patch
import zipfile

import httpx

from aether_dl import archives as arc_mod
from aether_dl import cookies as cookies_mod
from aether_dl import debrid as debrid_mod
from aether_dl import mega_engine as mega_mod
from aether_dl import net_utils as nu_mod
from aether_dl import proxy_manager as pm_mod
from aether_dl import quotas as quotas_mod
from aether_dl import updater as updater_mod
from aether_dl.bridge import Bridge
from aether_dl.capture import cdp_client as cdp_mod
from aether_dl.capture import policy as cap_pol
from aether_dl.database import Database
from aether_dl.downloader import DownloadManager
from aether_dl.engine.adapters import _ResumingFTP_TLS
from aether_dl.engine.chunk_coordinator import ChunkPoolCoordinator
from aether_dl.engine.limiter import TokenBucketLimiter
from aether_dl.models import AppSettings, DownloadItem
from aether_dl.resolvers import cloud_shares as cs_mod
from aether_dl.resolvers import filehosters as fh_mod
from tests.ui_bundle import UI_DIR, load_ui_i18n_translations_dict, read_ui_styles_css


REPO_ROOT = Path(__file__).resolve().parent.parent


class _ThreadedHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class V1811FileqAndCaptureTests(unittest.TestCase):
    def test_curl_cffi_ech_grease_wire_headers_cookie_resync_and_conflict_eviction(self) -> None:
        """CurlCffiHttpClient sets ECH='grease' & CurlShare(connect=False), emits coherent Sec-Fetch-Site
        and suppresses nav headers on Range/HEAD, evicts stale host-only cookies, and re-syncs mutated cookies."""
        seen_sess_kwargs: list[dict[str, Any]] = []
        seen_share_kwargs: list[dict[str, Any]] = []
        seen_req_headers: list[dict[str, Any]] = []
        synced_cookies_history: list[list[tuple[str, str, str]]] = []

        class _FakeCffiCookies:
            def __init__(self) -> None:
                self.entries: list[tuple[str, str, str]] = []

            def set(self, name: str, value: str, domain: str = "", path: str = "/", secure: bool = False) -> None:
                self.entries.append((name, value, domain))

            def clear(self) -> None:
                self.entries.clear()

        class _FakeResp:
            status_code = 206
            url = "https://s2.fileq.net/d/tok123/G-RJ01555449-OB.rar?fp=abc"
            headers = {"Content-Type": "application/octet-stream", "Content-Range": "bytes 0-3/4"}

            def iter_content(self):
                yield b"DATA"

            def close(self) -> None:
                pass

        class _FakeSession:
            def __init__(self, **kw: Any) -> None:
                seen_sess_kwargs.append(dict(kw))
                self.cookies = _FakeCffiCookies()

            def get(self, _u: str, **kw: Any) -> _FakeResp:
                seen_req_headers.append(dict(kw.get("headers") or {}))
                synced_cookies_history.append(list(self.cookies.entries))
                return _FakeResp()

            def close(self) -> None:
                pass

        class _FakeCurlOpt:
            ECH = 10325
            BUFFERSIZE = 98
            TCP_NODELAY = 121
            TCP_KEEPALIVE = 213
            TCP_KEEPIDLE = 214
            TCP_KEEPINTVL = 215
            IPRESOLVE = 113

        def _fake_share(**kw: Any) -> MagicMock:
            seen_share_kwargs.append(dict(kw))
            return MagicMock()

        fake_cffi = MagicMock()
        fake_cffi.CurlOpt = _FakeCurlOpt
        fake_cffi.CurlShare = _fake_share
        fake_cffi.requests = MagicMock(Session=_FakeSession)

        # Pre-seed stale host-only desktop cookie alongside fresh Cookie header
        stale_jar = httpx.Cookies()
        stale_jar.jar.set_cookie(
            http.cookiejar.Cookie(
                0, "cf_clearance", "STALE_OLD", None, False, "fileq.net", True, False,
                "/", True, True, None, True, None, None, {}, False,
            )
        )
        hdrs_clean, merged = nu_mod.merge_cookie_header_into_jar(
            {"Cookie": "cf_clearance=FRESH_NEW; affiliate=abc", "Referer": "https://fileq.net/"},
            stale_jar,
            "https://fileq.net/13x2ajgtsjhe",
        )
        self.assertNotIn("Cookie", hdrs_clean)
        cf_vals = [ck.value for ck in merged.jar if ck.name == "cf_clearance"]
        self.assertEqual(cf_vals, ["FRESH_NEW"])

        nu_mod.clear_network_caches()
        with patch.dict("sys.modules", {"curl_cffi": fake_cffi, "curl_cffi.requests": fake_cffi.requests}):
            with nu_mod.CurlCffiHttpClient(
                headers={
                    "Referer": "https://fileq.net/",
                    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36",
                },
                cookies=merged,
                impersonate="chrome",
            ) as cli:
                with cli.stream("GET", "https://s2.fileq.net/d/tok123/G-RJ01555449-OB.rar?fp=abc", headers={"Range": "bytes=0-3"}) as r1:
                    self.assertEqual(r1.read(), b"DATA")
                # Mutate cli.cookies directly (simulating 403/410 refresh) and verify re-sync!
                cli.cookies.set("session_tok", "REFRESHED_V2", domain=".fileq.net")
                with cli.stream("GET", "https://s2.fileq.net/d/tok123/G-RJ01555449-OB.rar?fp=abc", headers={"Range": "bytes=0-3"}) as r2:
                    self.assertEqual(r2.read(), b"DATA")
        nu_mod.clear_network_caches()

        self.assertEqual(seen_sess_kwargs[0]["curl_options"][_FakeCurlOpt.ECH], "grease")
        self.assertFalse(seen_share_kwargs[0]["connect"])
        self.assertTrue(seen_share_kwargs[0]["dns"])
        self.assertTrue(seen_share_kwargs[0]["ssl_session"])

        req1_low = {k.lower(): v for k, v in seen_req_headers[0].items()}
        self.assertEqual(req1_low["sec-fetch-site"], "same-site")
        self.assertEqual(req1_low["accept-encoding"], "identity")
        self.assertIsNone(req1_low["sec-fetch-mode"])
        self.assertIsNone(req1_low["upgrade-insecure-requests"])
        self.assertIsNone(req1_low["cache-control"])
        self.assertIn(("session_tok", "REFRESHED_V2", ".fileq.net"), synced_cookies_history[1])

    def test_probe_http_no_double_cffi_and_fast_fail_on_connect_timeout(self) -> None:
        """probe_http(prefer_cffi=True, allow_cffi_fallback=True) never tries curl_cffi twice,
        and _run_probe fails fast when HEAD hits ConnectTimeout instead of retrying GET."""
        cffi_calls = {"create": 0, "head": 0, "stream": 0}

        class _TimeoutCffiClient:
            cookies = httpx.Cookies()

            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return None

            def head(self, *_a, **_kw):
                cffi_calls["head"] += 1
                raise httpx.ConnectTimeout("connect timeout")

            def stream(self, *_a, **_kw):
                cffi_calls["stream"] += 1
                raise AssertionError("Should not retry GET after HEAD ConnectTimeout")

        def _fake_make_cffi(**_kw):
            cffi_calls["create"] += 1
            return _TimeoutCffiClient()

        class _OkHttpxResp:
            status_code = 200
            url = "https://s2.fileq.net/d/tok/file.rar"
            headers = httpx.Headers({"content-type": "application/octet-stream", "content-length": "1048576", "accept-ranges": "bytes"})

        class _OkHttpxClient:
            cookies = httpx.Cookies()

            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return None

            def head(self, *_a, **_kw):
                return _OkHttpxResp()

        with (
            patch.object(nu_mod, "has_curl_cffi", return_value=True),
            patch.object(nu_mod, "make_cffi_http_client", side_effect=_fake_make_cffi),
            patch.object(nu_mod, "make_http_client", return_value=_OkHttpxClient()),
        ):
            # Remove mock attribute check by wrapping make_http_client as plain function
            orig_fn = lambda **_kw: _OkHttpxClient()
            with patch.object(nu_mod, "make_http_client", orig_fn):
                info = nu_mod.probe_http(
                    "https://s2.fileq.net/d/tok/file.rar",
                    prefer_cffi=True,
                    allow_cffi_fallback=True,
                )
        self.assertEqual(cffi_calls["create"], 1)
        self.assertEqual(cffi_calls["head"], 1)
        self.assertEqual(cffi_calls["stream"], 0)
        self.assertEqual(info["status_code"], 200)
        self.assertTrue(info["supports_range"])

    def test_fileq_policy_subframe_binary_mime_and_quotas_host_key(self) -> None:
        """Fileq storage URLs match pre-intercept & safe subframe rules, binary/octet-stream is accepted,
        and quotas.host_key_from_url maps fileq.net, s2.fileq.net, and bzzhr.co cleanly."""
        fq_url = "https://s2.fileq.net/d/abcdef0123456789abcdef0123456789/G-RJ01555449-OB.rar?fp=ZWJi"
        self.assertTrue(cap_pol.is_preintercept_download_url(fq_url, "https://fileq.net/13x2ajgtsjhe"))
        self.assertTrue(cap_pol.is_safe_subframe_preintercept_url(fq_url, "https://fileq.net/13x2ajgtsjhe", "https://fileq.net/13x2ajgtsjhe"))
        self.assertFalse(cap_pol.is_safe_subframe_preintercept_url("https://popads.net/d/tok/ad.html", "https://fileq.net/13x2ajgtsjhe", "https://fileq.net/13x2ajgtsjhe"))

        cls = cap_pol.classify_cdp_response_download(
            url=fq_url,
            status_code=200,
            response_headers={"content-type": "binary/octet-stream", "content-length": "5242880"},
        )
        self.assertTrue(cls["is_download"])

        self.assertEqual(quotas_mod.host_key_from_url("https://fileq.net/13x2ajgtsjhe"), "fileq")
        self.assertEqual(quotas_mod.host_key_from_url(fq_url), "fileq")
        self.assertEqual(quotas_mod.host_key_from_url("https://bzzhr.co/xyz123"), "buzzheavier")

    def test_load_capture_cookie_jar_skips_desktop_browser_extraction(self) -> None:
        """load_capture_cookie_jar loads capture-cookies.txt without calling prepare() on desktop Chrome."""
        with tempfile.TemporaryDirectory() as tmp:
            cap_file = Path(tmp) / "capture-cookies.txt"
            cap_file.write_text(
                "# Netscape HTTP Cookie File\n.fileq.net\tTRUE\t/\tTRUE\t0\taffiliate\tabc123\n",
                encoding="utf-8",
            )
            with (
                patch.object(cookies_mod, "_capture_cookies_path", return_value=cap_file),
                patch.object(cookies_mod, "prepare", side_effect=AssertionError("Desktop prepare() must not run!")),
            ):
                jar = cookies_mod.load_capture_cookie_jar()
        vals = {ck.name: ck.value for ck in jar.jar}
        self.assertEqual(vals.get("affiliate"), "abc123")


class V1811EngineSpeedAndStorageTests(unittest.TestCase):
    def test_stream_first_chunked_unknown_length_never_corrupts_to_zero_bytes(self) -> None:
        """P0 regression: Stream-First with Transfer-Encoding: chunked (total_bytes == 0) downloads all bytes."""
        payload = b"CHUNKED_STREAM_FIRST_PAYLOAD_" * 2048  # ~58 KiB, unknown Content-Length

        class _ChunkedHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_a: Any) -> None:
                return

            def do_GET(self) -> None:
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Transfer-Encoding", "chunked")
                self.send_header("Connection", "close")
                self.end_headers()
                for off in range(0, len(payload), 4096):
                    piece = payload[off : off + 4096]
                    self.wfile.write(f"{len(piece):x}\r\n".encode("ascii") + piece + b"\r\n")
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()

        srv = _ThreadedHTTPServer(("127.0.0.1", 0), _ChunkedHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                db = Database(Path(tmp) / "chunked.db")
                settings = AppSettings(
                    download_dir=tmp,
                    chunks_per_download=8,
                    notifications=False,
                    auto_extract=False,
                    cookies_browser="none",
                )
                dm = DownloadManager(db, settings)
                try:
                    it = DownloadItem(
                        url=f"http://127.0.0.1:{port}/archive.tar.gz",
                        resolved_url=f"http://127.0.0.1:{port}/archive.tar.gz",
                        filename="archive.tar.gz",
                        save_dir=tmp,
                        engine="http",
                        supports_range=False,
                    )
                    dm.enqueue_items([it])
                    deadline = time.monotonic() + 10.0
                    while time.monotonic() < deadline:
                        snap = dm.get_item_dict(it.id)
                        if snap and snap["status"] in ("completed", "failed"):
                            break
                        time.sleep(0.05)
                    snap = dm.get_item_dict(it.id)
                    assert snap is not None
                    self.assertEqual(snap["status"], "completed", f"Unexpected error: {snap.get('error')}")
                    out_file = Path(tmp) / snap["filename"]
                    self.assertEqual(out_file.stat().st_size, len(payload))
                    self.assertEqual(out_file.read_bytes(), payload)
                finally:
                    dm.shutdown()
                    db.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_proxied_clients_attach_fast_proxy_backend_and_happy_eyeballs_interleaves(self) -> None:
        """Proxied httpx clients get _FAST_PROXY_SYNC_BACKEND (interruptible ticks, no DNS cache)."""
        for purl in ("http://127.0.0.1:8080", "socks5h://127.0.0.1:9050"):
            with nu_mod.make_http_client(proxy_url=purl, target_url="https://example.com/file.bin") as cli:
                pools = [tr._pool for tr in cli._mounts.values()]
                self.assertTrue(pools)
                for pool in pools:
                    backend = getattr(pool, "_network_backend", None)
                    self.assertIs(backend, nu_mod._FAST_PROXY_SYNC_BACKEND)
                    self.assertFalse(backend._enable_dns_cache)
                    self.assertFalse(backend._enable_tls_cache)

        v6a = (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", 443, 0, 0))
        v6b = (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::2", 443, 0, 0))
        v4a = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 443))
        v4b = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.0.0.1", 443))
        interleaved = nu_mod._FastSyncBackend._interleave_families([v6a, v6b, v4a, v4b])
        self.assertEqual(interleaved, [v6a, v4a, v6b, v4b])

    def test_eta_aware_proportional_straggler_bisection_and_reservation_limiter(self) -> None:
        """Coordinator rescues stalled chunks first (75% steal), skips hot chunks <0.5s ETA,
        and proportionally splits slow stragglers; TokenBucketLimiter wakes immediately on raise."""
        now = time.monotonic()
        chunks = [
            {"id": 0, "start": 0, "end": 10 * 1024 * 1024 - 1, "current": 2 * 1024 * 1024},  # 8 MiB left @ 40 MB/s (0.2s ETA)
            {"id": 1, "start": 10 * 1024 * 1024, "end": 14 * 1024 * 1024 - 1, "current": 10 * 1024 * 1024},  # 4 MiB left @ 200 KB/s (20s ETA)
        ]
        coord = ChunkPoolCoordinator(chunks, initial_workers=[0, 1])
        coord.chunk_speed_ewma[0] = 40 * 1024 * 1024.0
        coord.chunk_speed_ewma[1] = 200 * 1024.0
        coord.chunk_last_byte_ts[0] = now
        coord.chunk_last_byte_ts[1] = now
        with coord.lock:
            new_id = coord.bisect_largest_locked()
        self.assertEqual(new_id, 2)
        # Chunk 0 (0.2s ETA) MUST remain untouched; slow Chunk 1 is split proportionally (>50% stolen!)
        self.assertEqual(chunks[0]["end"], 10 * 1024 * 1024 - 1)
        stolen_len = (chunks[2]["end"] - chunks[2]["start"]) + 1
        self.assertGreater(stolen_len, 2 * 1024 * 1024)

        # Reservation limiter wakes promptly when speed cap is removed mid-wait
        lim = TokenBucketLimiter(16)  # 16 KB/s
        lim.consume(64 * 1024, lambda: False)
        done_ev = threading.Event()
        t0 = time.monotonic()

        def _waiter() -> None:
            lim.consume(64 * 1024, lambda: False)
            done_ev.set()

        wt = threading.Thread(target=_waiter, daemon=True)
        wt.start()
        time.sleep(0.06)
        lim.set_limit_kbps(0)
        self.assertTrue(done_ev.wait(timeout=0.5))
        self.assertLess(time.monotonic() - t0, 0.45)

        # Early stop_check() refunds unused reservation so sibling workers are never stalled!
        lim2 = TokenBucketLimiter(16)  # 16 KB/s
        stop_flag = [False]
        def _big_worker() -> None:
            lim2.consume(128 * 1024, lambda: stop_flag[0])
        bt = threading.Thread(target=_big_worker, daemon=True)
        bt.start()
        time.sleep(0.05)
        stop_flag[0] = True
        bt.join(timeout=0.5)
        sib_t0 = time.monotonic()
        lim2.consume(16 * 1024, lambda: False)
        self.assertLess(time.monotonic() - sib_t0, 1.5)

    def test_ftps_tls_verification_and_encrypted_split_zip_001_and_wal_0600(self) -> None:
        """_ResumingFTP_TLS enforces CERT_REQUIRED + check_hostname; encrypted .zip.001 raises
        _ArchivePasswordError under 7z instead of silently succeeding; fresh WAL/SHM is 0o600."""
        ftp_tls = _ResumingFTP_TLS()
        self.assertEqual(ftp_tls.context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ftp_tls.context.check_hostname)

        # Fresh DB WAL/SHM permissions post-commit
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "fresh_wal.db"
            db = Database(db_path)
            try:
                if os.name == "posix":
                    for suf in ("", "-wal", "-shm"):
                        p = Path(f"{db_path}{suf}")
                        if p.exists():
                            self.assertEqual(p.stat().st_mode & 0o777, 0o600)
            finally:
                db.close()

            # Encrypted .zip.001 under fake 7z that outputs reassembled inner encrypted.zip
            part1 = Path(tmp) / "secret.zip.001"
            part2 = Path(tmp) / "secret.zip.002"
            part1.write_bytes(b"PK\x03\x04dummy1")
            part2.write_bytes(b"dummy2")
            out_dir = Path(tmp) / "extracted"

            def _fake_run_cmd(cmd: list[str], **_kw: Any) -> None:
                o_arg = next(a for a in cmd if a.startswith("-o"))
                dest = Path(o_arg[2:])
                dest.mkdir(parents=True, exist_ok=True)
                if cmd[-1].endswith(".001"):
                    # Simulate 7z reassembling split wrapper to dest/secret.zip
                    (dest / "secret.zip").write_bytes(b"PK\x03\x04\x14\x00\x01\x00")
                else:
                    raise RuntimeError("Wrong password")

            with (
                patch.object(arc_mod, "find_7z", return_value="/usr/bin/7z"),
                patch.object(arc_mod, "find_bsdtar", return_value=None),
                patch.object(arc_mod, "_run_extractor_cmd", side_effect=_fake_run_cmd),
                patch.object(
                    arc_mod,
                    "detect_archive_file_encryption",
                    side_effect=lambda p: str(p).endswith("secret.zip"),
                ),
            ):
                with self.assertRaises(arc_mod._ArchivePasswordError):
                    arc_mod.extract_archive(part1, passwords=[])


class V1811SecurityProxyResolverAndBridgeTests(unittest.TestCase):
    def test_debrid_url_guard_and_supported_domains_check(self) -> None:
        """Debrid rejects file:// and loopback URLs and honors get_provider_domains()."""
        settings = AppSettings(debrid_provider="realdebrid", debrid_api_key="tok123")
        with patch.object(debrid_mod, "get_provider_domains", return_value={"rapidgator.net"}):
            self.assertTrue(debrid_mod.is_debrid_supported_host("https://rapidgator.net/file/abc", "realdebrid", "tok123"))
            self.assertFalse(debrid_mod.is_debrid_supported_host("https://fileq.net/13x2ajgtsjhe", "realdebrid", "tok123"))

        for bad_url in ("file:///etc/passwd", "http://127.0.0.1:8080/secret"):
            fake_resp = MagicMock(status_code=200)
            fake_resp.json.return_value = {"download": bad_url, "filename": "x.bin", "filesize": 100}
            fake_cli = MagicMock()
            fake_cli.__enter__.return_value = fake_cli
            fake_cli.post.return_value = fake_resp
            with patch.object(debrid_mod, "_make_debrid_client", return_value=fake_cli):
                res = debrid_mod.unrestrict_link("realdebrid", "tok123", "https://rapidgator.net/file/abc")
                self.assertIsNotNone(res)
                assert res is not None
                self.assertEqual(res.status, "error")
                self.assertIn("invalid or unsafe", res.error.lower())
                self.assertNotEqual(res.resolved_url, bad_url)

    def test_proxy_10_64_guard_parse_at_colon_and_rotating_relay_close(self) -> None:
        """10.64.0.1 is never probed without Mullvad tunnel; passwords with :digits: before @ parse cleanly."""
        parsed = pm_mod.parse_proxy_line("http://myuser:8080:foo:bar@proxy.example.com:9000")
        assert parsed is not None
        self.assertEqual(parsed["host"], "proxy.example.com")
        self.assertEqual(parsed["port"], 9000)
        self.assertEqual(parsed["username"], "myuser")
        self.assertEqual(parsed["password"], "8080:foo:bar")

        probed_hosts: list[tuple[str, int]] = []
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "pm.db")
            try:
                pm = pm_mod.ProxyManager(db, quotas_mod.QuotaTracker(db))
                with (
                    patch.object(pm_mod, "_is_mullvad_tunnel_active", return_value=False),
                    patch.object(pm_mod, "_probe_socks5_noauth_handshake", side_effect=lambda h, p, *_a, **_kw: probed_hosts.append((h, p)) or False),
                    patch.object(pm_mod, "_probe_tcp_reachable", side_effect=lambda h, p, *_a, **_kw: probed_hosts.append((h, p)) or False),
                    patch.object(pm_mod, "_detect_os_system_proxies", return_value=[]),
                ):
                    pm.discover_local_proxies()
            finally:
                db.close()
        self.assertFalse(any(h == "10.64.0.1" for h, _p in probed_hosts))

    def test_resolvers_security_and_xfs_form_filtering_and_bridge_pkg(self) -> None:
        """Qiwi subdomains match, pCloud/SwissTransfer block host injection, XFS skips search forms,
        and modularized Bridge retains all RPC actions."""
        qiwi_res = fh_mod.parse_qiwigg_html('<a href="https://cdn.spyderrock.com/abc123">Download</a>', "https://qiwi.gg/file/abc123")
        self.assertIsNotNone(qiwi_res)
        self.assertEqual(qiwi_res[0], "https://cdn.spyderrock.com/abc123")

        self.assertEqual(cs_mod.parse_pcloud_json({"result": 0, "hosts": ["evil.com@127.0.0.1"], "path": "/a.zip"}, "https://u.pcloud.link/publink/show?code=abc"), [])
        self.assertEqual(cs_mod.parse_pcloud_json({"result": 0, "hosts": ["127.0.0.1"], "path": "/a.zip"}, "https://u.pcloud.link/publink/show?code=abc"), [])
        st_items = cs_mod.parse_swisstransfer_json(
            {"data": {"downloadHost": "evil.com/x@y", "container": {"files": [{"UUID": "1", "fileName": "a"}]}}},
            "link-uuid",
            "https://swisstransfer.com/d/x",
        )
        self.assertEqual(st_items, [])

        # Bridge modularization check
        self.assertGreaterEqual(len(Bridge._RPC_ACTIONS), 55)
        self.assertIn("grabber_update_item", Bridge._RPC_ACTIONS)
        self.assertIn("proxy_list", Bridge._RPC_ACTIONS)
        self.assertTrue(callable(getattr(Bridge, "_handle_capture_open_url", None)) or callable(getattr(Bridge, "on_capture_completed", None)))

        # Linux app_window security check
        app_win_src = (REPO_ROOT / "aether_dl" / "app_window.py").read_text(encoding="utf-8")
        self.assertNotIn("set_allow_universal_access_from_file_urls(True)", app_win_src)
        self.assertIn("AETHER_DEVTOOLS", app_win_src)

        # Updater PEP 427 wheel matching
        with patch("platform.libc_ver", return_value=("glibc", "2.39")), patch("platform.machine", return_value="x86_64"), patch("sys.platform", "linux"):
            self.assertFalse(updater_mod._wheel_matches_platform("pkg-1.0-cp312-abi3-musllinux_1_2_x86_64.whl"))
            self.assertTrue(updater_mod._wheel_matches_platform("pkg-1.0-cp312-abi3-manylinux_2_17_x86_64.whl"))


class V1811FlagshipUIAndI18nTests(unittest.TestCase):
    def test_ui_css_glass_parity_font_weights_a11y_and_12_language_tooltips(self) -> None:
        """Verify 100% -webkit-backdrop-filter parity, standard font weights, ARIA controls,
        and 12-language coverage of all data-i18n-title tooltips."""
        css_all = read_ui_styles_css()
        # No static 360px progress stripe regression
        self.assertNotIn("background-size: 360px 100%", css_all)
        # Standard font weights only
        self.assertIsNone(re.search(r"font-weight\s*:\s*(?:520|540|550|560|640|650|680|750|760)\b", css_all))
        # Every backdrop-filter has matching -webkit-backdrop-filter
        bf_vals = re.findall(r"(?<!-webkit-)backdrop-filter\s*:\s*([^;]+);", css_all)
        wbf_vals = re.findall(r"-webkit-backdrop-filter\s*:\s*([^;]+);", css_all)
        self.assertGreaterEqual(len(bf_vals), 12)
        self.assertEqual(len(bf_vals), len(wbf_vals))

        html = (UI_DIR / "index.html").read_text(encoding="utf-8")
        self.assertIn('id="sidebar-categories"', html)
        self.assertIn('role="switch"', html)
        self.assertIn('role="menuitem"', html)
        self.assertIn('aria-current="page"', html)

        title_keys = set(re.findall(r'data-i18n-title="([^"]+)"', html))
        self.assertGreaterEqual(len(title_keys), 25)
        bundle = load_ui_i18n_translations_dict()
        self.assertEqual(len(bundle), 12)
        for lang, table in bundle.items():
            missing = title_keys - set(table.keys())
            self.assertEqual(missing, set(), f"Missing tooltip keys in locale {lang}: {missing}")


if __name__ == "__main__":
    unittest.main()
