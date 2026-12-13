# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""v1.8.10 regression tests: Fileq native multi-chunk capture, engine speed & I/O, security/proxies, and UI/UX polish."""

from __future__ import annotations

import http.server
import json
import os
from pathlib import Path
import re
import socket
import stat
import sys
import tempfile
import threading
import time
from typing import Any
import unittest
from unittest.mock import MagicMock, patch

import httpx

from aether_dl.bridge import Bridge
from aether_dl.capture import chromium_manager as cm_mod
from aether_dl.capture.policy import (
    _PREINTERCEPT_BYPASS,
    is_preintercept_bypassed,
    is_preintercept_download_url,
    mark_preintercept_bypass,
)
import aether_dl.cookies as cookies_mod
from aether_dl.database import Database
from aether_dl.downloader import DownloadManager
from aether_dl.engine.chunk_coordinator import ChunkPoolCoordinator
import aether_dl.fs_io as fs_io_mod
import aether_dl.link_analyzer as la_mod
from aether_dl.models import AppSettings, DownloadItem, GrabbedItem
import aether_dl.net_utils as nu_mod
import aether_dl.platform_utils as pu_mod
import aether_dl.proxy_manager as pm_mod
from aether_dl.proxy_manager import LocalSocksHttpRelay, ProxyManager
from aether_dl.quotas import QuotaTracker
import aether_dl.resolvers.filehosters as fh_mod
import aether_dl.updater as upd_mod
from tests.helpers import StubWindow
from tests.ui_bundle import (
    INDEX_HTML_PATH,
    list_ordered_ui_stylesheets,
    load_ui_i18n_translations_dict,
)

try:
    import gi

    gi.require_version("JavaScriptCore", "6.0")
    from gi.repository import JavaScriptCore as JSC  # type: ignore[attr-defined]
except Exception:
    JSC = None

ROOT = Path(__file__).resolve().parent.parent


class TestV1810FileqCaptureAndCurlCffi(unittest.TestCase):
    """Live CurlCffiHttpClient and Fileq native multi-chunk capture handoff checks."""

    def test_live_curl_cffi_http_client_streaming_range_gzip_raw_and_inflight_close(self) -> None:
        if not nu_mod.has_curl_cffi():
            self.skipTest("curl_cffi not installed")

        payload = b"\x1f\x8b\x08\x00" + b"FILEQ-RAW-ARCHIVE-BYTES-" * 2048  # gzip magic must NOT be auto-decompressed
        seen_headers: list[dict[str, str]] = []

        class _RangeHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_a: object) -> None:
                return None

            def do_GET(self) -> None:
                seen_headers.append({k.lower(): v for k, v in self.headers.items()})
                rng = self.headers.get("Range") or ""
                m = re.match(r"bytes=(\d+)-(\d*)", rng)
                if m:
                    s = int(m.group(1))
                    e = int(m.group(2)) if m.group(2) else (len(payload) - 1)
                    e = min(e, len(payload) - 1)
                    body = payload[s : e + 1]
                    self.send_response(206)
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Content-Encoding", "gzip")
                    self.send_header("Content-Range", f"bytes {s}-{e}/{len(payload)}")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(200)
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RangeHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}/cgi-bin/dl.cgi?id=abc"
            cli = nu_mod.CurlCffiHttpClient(
                headers={
                    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
                },
                timeout=httpx.Timeout(10.0, connect=5.0, read=10.0),
            )
            with cli.stream("GET", url, headers={"Range": "bytes=0-0"}) as r1:
                self.assertEqual(r1.status_code, 206)
                self.assertEqual(b"".join(r1.iter_bytes()), payload[:1])
            with cli.stream("GET", url, headers={"Range": f"bytes=0-{len(payload) - 1}"}) as r2:
                self.assertEqual(r2.status_code, 206)
                got = b"".join(r2.iter_bytes(chunk_size=4096))
                # Close while stream is still open must defer session close cleanly without crashing
                cli.close()
            self.assertEqual(got, payload)
            self.assertTrue(cli._closed)
            self.assertEqual(cli._in_flight, 0)
            self.assertIsNone(cli._sess)
            # Client Hints derived cleanly to match Chrome/131 UA
            self.assertGreaterEqual(len(seen_headers), 2)
            self.assertIn("131", seen_headers[0].get("sec-ch-ua", ""))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_fileq_cgi_dl_and_cdn_urls_match_preintercept(self) -> None:
        self.assertTrue(
            is_preintercept_download_url(
                "https://fs7.fileq.net/cgi-bin/dl.cgi/tok123/game.rar",
                "https://fileq.net/13x2ajgtsjhe",
            )
        )
        self.assertTrue(
            is_preintercept_download_url(
                "https://fs7.fileq.net/d/tok123/game.rar",
                "https://fileq.net/13x2ajgtsjhe",
            )
        )
        self.assertFalse(
            is_preintercept_download_url(
                "https://fileq.net/assets/app.js",
                "https://fileq.net/13x2ajgtsjhe",
            )
        )

    def test_preintercept_bypass_never_poisons_orig_url_or_cdn(self) -> None:
        _PREINTERCEPT_BYPASS.clear()
        try:
            gate = "https://fileq.net/gate/step2"
            orig = "https://fileq.net/13x2ajgtsjhe"
            cdn = "https://fs5.fileq.net/d/tok/game.rar"
            mark_preintercept_bypass(gate, exact=True)
            self.assertTrue(is_preintercept_bypassed(gate))
            self.assertFalse(is_preintercept_bypassed(orig))
            self.assertFalse(is_preintercept_bypassed(cdn))
        finally:
            _PREINTERCEPT_BYPASS.clear()

    def test_response_stage_503_slot_contention_releases_chrome_and_hands_off_native(self) -> None:
        """When first HTTP handoff sees 503/429 because Chrome holds the host's 1-slot Response stream,
        AetherDL must abort Chrome's paused response first to free Slot #1, then hand off native HTTP."""
        fake_ws = MagicMock()
        fake_ws._closed = False
        bridge = MagicMock()
        bridge.settings = AppSettings(chunks_per_download=8)
        verdict_cbs: dict[str, Any] = {}
        enqueued_items: list[DownloadItem] = []

        class _StubDlMgr:
            def register_preintercept_verdict(self, did: str, cb: Any) -> None:
                verdict_cbs[did] = cb

            def clear_preintercept_verdict(self, did: str) -> None:
                verdict_cbs.pop(did, None)

            def enqueue_items(self, items: list[DownloadItem]) -> None:
                enqueued_items.extend(items)
                # First attempt hits HTTP 503 because Chrome's paused Response socket still holds Slot #1
                if len(enqueued_items) == 1:
                    cb = verdict_cbs.pop(items[0].id, None)
                    if cb:
                        cb(False, "HTTP 503 Service Temporarily Unavailable")

            def force_start(self, _did: str) -> None:
                return None

            def remove(self, _did: str, delete_file: bool = False) -> None:
                return None

            def mark_cffi_tls_host(self, *_a: Any) -> None:
                return None

        bridge.downloader = _StubDlMgr()

        mgr = cm_mod.ChromiumCaptureManager(bridge)
        mgr._ws = fake_ws
        mgr._session_seq = 7
        mgr._context = {
            "orig_url": "https://fileq.net/13x2ajgtsjhe",
            "save_dir": tempfile.gettempdir(),
            "grabbed_id": "g_fq",
            "replace_download_id": "",
        }
        mgr._user_agent = "Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36"

        dl_url = "https://fs3.fileq.net/d/tok777/G-RJ01555449-OB.rar"
        req_id = "resp-req-503"
        with (
            patch.object(mgr, "_export_cookies", return_value=[]),
            patch.object(mgr, "close_window"),
            patch("aether_dl.capture.chromium_manager.time.sleep", return_value=None),
        ):
            mgr._handle_preintercept_download(
                dl_url,
                {"Referer": "https://fileq.net/13x2ajgtsjhe"},
                session_snapshot=(dict(mgr._context), "https://fileq.net/13x2ajgtsjhe", mgr._user_agent, 7),
                request_id=req_id,
                is_response_stage=True,
                response_meta={
                    "filename": "G-RJ01555449-OB.rar",
                    "content_length": 25_000_000,
                    "supports_range": True,
                },
            )

        fake_ws.send.assert_called_with("Fetch.failRequest", {"requestId": req_id, "errorReason": "Aborted"})
        self.assertEqual(len(enqueued_items), 2)
        final_item = enqueued_items[-1]
        self.assertEqual(final_item.engine, "http")
        self.assertEqual(final_item.quality_label, "Captured")
        self.assertEqual(final_item.filename, "G-RJ01555449-OB.rar")


class TestV1810EngineSpeedIOAndDatabase(unittest.TestCase):
    """Engine speed tuning, straggler rescue grace window, FALLOC_FL_KEEP_SIZE, and WAL permissions."""

    def test_defaults_straggler_grace_window_and_db_wal_permissions(self) -> None:
        cfg = AppSettings()
        self.assertEqual(cfg.chunks_per_download, 8)
        self.assertEqual(cfg.torrent_max_peers, 200)

        # Freshly claimed 768 KiB chunk (< 1 MiB normal bisection threshold, >= 512 KiB stall-rescue threshold)
        # must NOT be rescued during the claim grace window, then MUST rescue once stalled >= 2.5s!
        chunks = [{"id": 0, "start": 0, "end": 768 * 1024 - 1, "current": 0}]
        coord = ChunkPoolCoordinator(chunks, initial_workers=[0])
        self.assertIn(0, coord.chunk_claimed_ts)
        with coord.lock:
            self.assertIsNone(coord.bisect_largest_locked())
            coord.chunk_claimed_ts[0] = time.monotonic() - 10.0
            rescued_id = coord.bisect_largest_locked()
            self.assertEqual(rescued_id, 1)

        with tempfile.TemporaryDirectory() as tmp:
            # Linux fallocate with FALLOC_FL_KEEP_SIZE leaves st_size == 0
            f = Path(tmp) / "prealloc.part"
            fd = os.open(str(f), os.O_CREAT | os.O_RDWR, 0o644)
            try:
                fs_io_mod._fast_preallocate(fd, 1024 * 1024, keep_size=True)
            finally:
                os.close(fd)
            if sys.platform.startswith("linux"):
                self.assertEqual(f.stat().st_size, 0)

            # Database restricts .db, -wal, and -shm to 0o600 on POSIX
            db_path = Path(tmp) / "secure.db"
            db = Database(db_path)
            try:
                db.save_settings(AppSettings(download_dir=tmp))
                if os.name != "nt":
                    self.assertEqual(stat.S_IMODE(db_path.stat().st_mode), 0o600)
                    for suffix in ("-wal", "-shm"):
                        sp = Path(f"{db_path}{suffix}")
                        if sp.exists():
                            self.assertEqual(stat.S_IMODE(sp.stat().st_mode), 0o600)
            finally:
                db.close()

    def test_archive_password_saved_persists_via_bridge_callback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "pw.db")
            cfg = AppSettings(download_dir=tmp, archive_passwords=[])
            dm = DownloadManager(db, cfg)
            br = Bridge(StubWindow(), db, dm, cfg)  # type: ignore[arg-type]
            try:
                it = DownloadItem(
                    id="dl-pw-1",
                    url="https://example.com/secret.zip",
                    filename="secret.zip",
                    save_dir=tmp,
                    status="downloading",
                    password_protected=True,
                )
                with dm._lock:
                    dm._items[it.id] = it
                    db.upsert_download(it)
                res = dm.set_archive_password(it.id, "Hunter2!", save_to_list=True, extract_now=False)
                self.assertTrue(res["ok"])
                reloaded = db.load_settings()
                self.assertIn("Hunter2!", reloaded.archive_passwords)
            finally:
                br.shutdown()
                dm.shutdown()
                db.close()


class TestV1810SecurityProxiesResolversAndPlatform(unittest.TestCase):
    """Wave 3 security hardening, proxy relay/selection, resolvers, cookies, updater, and Windows reveal."""

    def test_redirect_unwrapper_and_capture_open_url_block_non_http_schemes(self) -> None:
        self.assertEqual(la_mod._decode_adfly_ysmm("invalid"), None)

        fake_resp = httpx.Response(302, headers={"Location": "file:///etc/passwd"})

        class _FakeStreamCtx:
            def __enter__(self) -> httpx.Response:
                return fake_resp

            def __exit__(self, *_a: object) -> None:
                return None

        with patch("aether_dl.link_analyzer._make_analyzer_client") as mk:
            cli = MagicMock()
            cli.__enter__.return_value = cli
            cli.stream.return_value = _FakeStreamCtx()
            mk.return_value = cli
            out_url, _needs_cap = la_mod.unwrap_redirect_chain("https://bit.ly/evil")
            self.assertEqual(out_url, "https://bit.ly/evil")

        # 215-byte UTF-8 filename cap in replace_media_ext
        long_name = ("あ" * 100) + ".webm"
        replaced = la_mod.replace_media_ext(long_name, ".mp4")
        self.assertTrue(replaced.endswith(".mp4"))
        self.assertLessEqual(len(replaced.encode("utf-8")), 215)

        # Bridge capture_open_url blocks file:// and javascript:
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "capsec.db")
            cfg = AppSettings(download_dir=tmp, debrid_api_key="MY_DEBRID_SECRET_99")
            dm = DownloadManager(db, cfg)
            win = StubWindow()
            br = Bridge(win, db, dm, cfg)  # type: ignore[arg-type]
            try:
                replies: list[tuple[str, bool, Any, str | None]] = []
                br._reply = lambda rid, ok, data=None, error=None: replies.append((rid, ok, data, error))  # type: ignore[method-assign]
                br.handle_message(json.dumps({"reqId": "r1", "action": "capture_open_url", "payload": {"url": "file:///etc/passwd"}}))
                br.handle_message(json.dumps({"reqId": "r2", "action": "capture_open_url", "payload": {"url": "javascript:alert(1)"}}))
                self.assertEqual(len(replies), 2)
                self.assertFalse(replies[0][1])
                self.assertFalse(replies[1][1])
                self.assertIn("http://", str(replies[0][3]))

                # _redact_bridge_error strips debrid_api_key too
                redacted = br._redact_bridge_error("Debrid failed with token MY_DEBRID_SECRET_99")
                self.assertNotIn("MY_DEBRID_SECRET_99", redacted)
                self.assertIn("[REDACTED]", redacted)
            finally:
                br.shutdown()
                dm.shutdown()
                db.close()

    def test_proxy_secret_redaction_self_loop_guard_captive_portal_and_priority_routing(self) -> None:
        # IPv6 4-tuple and query secret redaction
        s1 = pm_mod.redact_proxy_secrets("err [2001:db8::1]:1080:alice:TopSecretPass failed")
        self.assertNotIn("TopSecretPass", s1)
        s2 = pm_mod.redact_proxy_secrets("GET https://api.example/x?api_key=XYZ999&token=ABC123&ok=1")
        self.assertNotIn("XYZ999", s2)
        self.assertNotIn("ABC123", s2)
        self.assertIn("ok=1", s2)

        # LocalSocksHttpRelay blocks self-port recursion with 403 Forbidden
        relay = LocalSocksHttpRelay("127.0.0.1", 9050)
        try:
            with socket.create_connection(("127.0.0.1", relay.port), timeout=3.0) as sock:
                sock.sendall(
                    f"CONNECT 127.0.0.1:{relay.port} HTTP/1.1\r\nHost: 127.0.0.1:{relay.port}\r\n\r\n".encode()
                )
                resp = sock.recv(512)
            self.assertIn(b"403", resp)
        finally:
            relay.close()

        # test_proxy rejects HTML 200 captive portals & select_route prefers non-Tor over Tor under always_proxy
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "pm.db")
            pm = ProxyManager(db, QuotaTracker(db))
            try:
                p_tor = pm.add_proxies("socks5h://127.0.0.1:9050")[0]
                p_vpn = pm.add_proxies("socks5h://10.64.0.1:1080")[0]
                tor_id = p_tor["id"]
                vpn_id = p_vpn["id"]
                # Captive portal HTML 200 rejected
                fake_cli = MagicMock()
                fake_cli.__enter__.return_value = fake_cli
                fake_cli.get.return_value = httpx.Response(
                    200,
                    headers={"content-type": "text/html"},
                    text="<html><body>Captive Login</body></html>",
                )
                with patch("aether_dl.proxy_manager.make_http_client", return_value=fake_cli):
                    res = pm.test_proxy(vpn_id)
                self.assertFalse(res["ok"])

                # Clear captive-portal quarantine and mark both healthy -> always_proxy selects non-Tor VPN before Tor
                pm.clear_quarantine(vpn_id)
                db.upsert_proxy({**p_tor, "last_ok_at": time.time(), "last_error": "", "last_ip": "1.2.3.4", "last_latency_ms": 40})
                db.upsert_proxy({**p_vpn, "last_ok_at": time.time(), "last_error": "", "last_ip": "5.6.7.8", "last_latency_ms": 25})
                cfg = AppSettings(proxy_mode="always_proxy")
                rt = pm.select_route(cfg, host_key="fileq.net", url="https://fileq.net/abc", allow_dns_lookup=False)
                self.assertIn(vpn_id, rt.route_id)
            finally:
                pm.shutdown()
                db.close()

    def test_buzzheavier_streaming_200_cookies_snapshot_updater_and_windows_reveal(self) -> None:
        # Buzzheavier direct binary 200 handled via streaming without downloading full body into RAM
        class _FakeStreamResp:
            status_code = 200
            headers = {
                "content-type": "application/octet-stream",
                "content-length": "5368709120",
                "content-disposition": 'attachment; filename="huge_game.rar"',
            }
            url = "https://buzzheavier.com/abc123/download"

            def __enter__(self) -> "_FakeStreamResp":
                return self

            def __exit__(self, *_a: object) -> None:
                return None

            def read(self) -> bytes:
                raise AssertionError("Must NOT call resp.read() on a 5 GB binary 200!")

        fake_cli = MagicMock()
        fake_cli.__enter__.return_value = fake_cli
        fake_cli.get.return_value = httpx.Response(200, text="<html><title>huge_game.rar</title></html>")
        fake_cli.stream.return_value = _FakeStreamResp()
        with patch("aether_dl.resolvers.filehosters._make_resolver_client", return_value=fake_cli):
            items = fh_mod._resolve_buzzheavier("https://buzzheavier.com/abc123")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].filename, "huge_game.rar")
        self.assertEqual(items[0].size_bytes, 5368709120)

        # Immutable content-addressed ydl_cookie_opts snapshots + >16 MiB cookie file guard
        with tempfile.TemporaryDirectory() as tmp:
            big_ck = Path(tmp) / "huge_cookies.txt"
            with open(big_ck, "wb") as f:
                f.seek(17 * 1024 * 1024)
                f.write(b"\n")
            res_big = cookies_mod._from_file(str(big_ck))
            self.assertFalse(res_big.ok)
            self.assertEqual(res_big.count, 0)

            small_ck = Path(tmp) / "cookies.txt"
            small_ck.write_text("# Netscape HTTP Cookie File\n.example.com\tTRUE\t/\tTRUE\t0\tsid\tabc\n", encoding="utf-8")
            with patch("aether_dl.cookies._cache_dir", return_value=Path(tmp)):
                o1 = cookies_mod.ydl_cookie_opts("file", str(small_ck))
                o2 = cookies_mod.ydl_cookie_opts("file", str(small_ck))
            self.assertEqual(o1["cookiefile"], o2["cookiefile"])
            self.assertTrue(Path(o1["cookiefile"]).name.startswith("ck-"))

        # Updater strips NO_PROXY when PIP_PROXY is active & skips uninstalled py7zr on Python >= 3.14
        seen_pip_env: dict[str, str] = {}

        def _fake_subproc_run(_cmd: Any, **kw: Any) -> Any:
            seen_pip_env.update(kw.get("env") or {})
            return MagicMock(returncode=0, stdout="Successfully installed httpx", stderr="")

        with (
            patch.dict(os.environ, {"NO_PROXY": "*", "no_proxy": "pypi.org", "HTTP_PROXY": "http://1.2.3.4:8080"}, clear=False),
            patch.object(upd_mod, "get_updater_environment", return_value={"can_update_in_app": True, "in_venv": True, "externally_managed": False, "frozen": False}),
            patch("aether_dl.updater.subprocess.run", side_effect=_fake_subproc_run),
            patch.object(upd_mod, "check_package_updates", return_value={"ok": True, "packages": []}),
        ):
            upd_mod.update_packages(["httpx"], proxy_url="http://127.0.0.1:8888")
        self.assertEqual(seen_pip_env.get("PIP_PROXY"), "http://127.0.0.1:8888")
        self.assertNotIn("NO_PROXY", seen_pip_env)
        self.assertNotIn("no_proxy", seen_pip_env)
        self.assertNotIn("HTTP_PROXY", seen_pip_env)

        with patch.object(upd_mod.sys, "version_info", (3, 15, 2)), patch.object(
            upd_mod.importlib.util, "find_spec", side_effect=lambda name: None if name == "py7zr" else object()
        ):
            active_names = [p["name"] for p in upd_mod._active_managed_packages()]
            self.assertNotIn("py7zr", active_names)

        # Windows reveal uses SHOpenFolderAndSelectItems for filenames containing commas
        with tempfile.TemporaryDirectory() as tmp:
            comma_file = Path(tmp) / "a,b.rar"
            comma_file.write_bytes(b"ok")
            with (
                patch.object(pu_mod, "_on_windows", return_value=True),
                patch.object(pu_mod, "_win_reveal_via_shell32", return_value=True) as sh_mock,
            ):
                self.assertTrue(pu_mod.reveal_in_folder(comma_file))
                sh_mock.assert_called_once()

    def test_bridge_manual_local_proxy_scan_and_grabber_dedupe_and_debrid_redownload_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "br1810.db")
            cfg = AppSettings(download_dir=tmp, auto_discover_local_proxies=False, debrid_provider="none")
            dm = DownloadManager(db, cfg)
            br = Bridge(StubWindow(), db, dm, cfg)  # type: ignore[arg-type]
            try:
                # Manual "Scan Local" button calls force_scan=True even when auto_discover_local_proxies=False
                with patch.object(br, "_run_local_proxy_discovery", return_value={"discovered": []}) as disc_mock:
                    br._rpc_proxies_discover_local({"notify": True})
                    disc_mock.assert_called_once_with(notify_toast=True, force_scan=True)

                # start_grabbed_items deduplicates against already active/queued download
                existing = DownloadItem(
                    id="dl-active-1",
                    url="https://example.com/archive.zip",
                    filename="archive.zip",
                    save_dir=tmp,
                    status="downloading",
                )
                with dm._lock:
                    dm._items[existing.id] = existing
                    db.upsert_download(existing)
                br._grabbed = [
                    GrabbedItem(
                        id="g1",
                        url="https://example.com/archive.zip",
                        filename="archive.zip",
                        save_dir=tmp,
                        selected=True,
                        status="ready",
                    )
                ]
                with patch.object(dm, "enqueue_items") as enq_mock:
                    started = br.start_grabbed_items()
                self.assertEqual(started, 0)
                enq_mock.assert_not_called()

                # Redownload clears stale "Debrid (Real-Debrid)" package name when Debrid is disabled
                old_deb = DownloadItem(
                    id="dl-deb-old",
                    url="https://fileq.net/abc",
                    filename="file.rar",
                    package_name="Debrid (Real-Debrid)",
                    quality_label="Debrid Direct",
                    save_dir=tmp,
                    status="completed",
                )
                with dm._lock:
                    dm._items[old_deb.id] = old_deb
                    db.upsert_download(old_deb)
                with patch.object(dm, "enqueue_items") as enq_mock:
                    br._rpc_download_redownload({"id": old_deb.id})
                enq_mock.assert_called_once()
                new_dl = enq_mock.call_args[0][0][0]
                self.assertNotIn("Debrid", new_dl.package_name)
                self.assertNotEqual(new_dl.quality_label, "Debrid Direct")
            finally:
                br.shutdown()
                dm.shutdown()
                db.close()


class TestV1810FrontendDesignA11yAndWorkflows(unittest.TestCase):
    """CSS prefix/font-weight hygiene, 12-language new keys, HTML defaults, and JSC interactive workflows."""

    def test_css_webkit_backdrop_parity_and_standard_font_weights_and_new_i18n_keys(self) -> None:
        non_std_weights = re.compile(r"font-weight\s*:\s*(520|540|550|560|640|650|680|720|750|760)\b")
        block_re = re.compile(r"\{([^{}]*)\}")
        for css_path in list_ordered_ui_stylesheets():
            txt = css_path.read_text(encoding="utf-8")
            rel = css_path.relative_to(ROOT).as_posix()
            self.assertIsNone(non_std_weights.search(txt), f"Non-standard font-weight found in {rel}")
            for m in block_re.finditer(txt):
                body = m.group(1)
                bf = re.search(r"(?<![a-z-])backdrop-filter\s*:\s*([^;]+);", body)
                wbf = re.search(r"-webkit-backdrop-filter\s*:\s*([^;]+);", body)
                if bf:
                    self.assertIsNotNone(wbf, f"Missing -webkit-backdrop-filter in {rel}: {bf.group(0)}")
                    assert wbf is not None
                    self.assertEqual(bf.group(1).strip(), wbf.group(1).strip(), rel)

        html = INDEX_HTML_PATH.read_text(encoding="utf-8")
        self.assertIn('id="pill-chunks">8<', html)
        self.assertIn('role="listbox"', html)
        self.assertIn('aria-live="polite"', html)
        self.assertIn('class="swatch-sidebar"', html)

        trans = load_ui_i18n_translations_dict()
        new_keys = (
            "toast.dismiss",
            "toast.clipboard_empty_title",
            "toast.clipboard_empty_msg",
            "toast.no_valid_urls_title",
            "toast.no_valid_urls_msg",
            "inspector.quota_cooldown",
            "inspector.view_quotas",
            "modal.capture.empty_url",
            "ctx.pkg_download_now",
            "ctx.pkg_select_all",
            "ctx.pkg_deselect_all",
            "ctx.pkg_set_folder",
            "ctx.pkg_remove",
        )
        for lang, table in trans.items():
            for k in new_keys:
                self.assertIn(k, table, f"Missing {k} in {lang}")
                self.assertTrue(table[k].strip(), f"Empty {k} in {lang}")

    @unittest.skipIf(JSC is None, "JavaScriptCore 6.0 required")
    def test_jsc_per_key_update_setting_and_expired_human_gate_and_grabber_pkg_key(self) -> None:
        assert JSC is not None
        from tests.test_frontend_jsc import FrontendJscAndWindowTests

        harness = FrontendJscAndWindowTests()
        ctx = harness._boot_app_js(
            init_payload={
                "settings": {"language": "en", "theme": "dark", "chunks_per_download": 8, "proxy_mode": "off"},
                "downloads": [
                    {
                        "id": "dl1",
                        "url": "https://fileq.net/abc",
                        "filename": "game.rar",
                        "package_name": "Fileq",
                        "save_dir": "/tmp/dl",
                        "status": "paused",
                        "engine": "http",
                        "quality_label": "",
                        "downloaded_bytes": 1024,
                        "total_bytes": 4096,
                        "quota_reset_at": time.time() + 300,
                    }
                ],
                "grabbed": [
                    {"id": "g1", "url": "https://a/1", "filename": "1.rar", "package_name": "", "engine": "http", "selected": True, "status": "ready"},
                    {"id": "g2", "url": "https://a/2", "filename": "2.rar", "package_name": "", "engine": "http", "selected": True, "status": "ready"},
                ],
            }
        )
        res = harness._eval_json(
            ctx,
            r"""(() => {
              const api = globalThis.__AETHER_HOOK__;
              // 1. Collapsed "Grabbed Links" package survives grabber_updated event
              api.state.collapsedPackages.add("Grabbed Links");
              api.handleBackendEvent("grabber_updated", { grabbed: api.state.grabbed, analyzing_count: 0 });
              const keptCollapsed = api.state.collapsedPackages.has("Grabbed Links");

              // 2. Expired human_gate hides progress bar instead of sticking at 100%
              api.handleBackendEvent("capture_assistant_status", {
                active: true, hidden: false, phase: "human_gate", host: "fileq.net",
                seconds: 0, initial_seconds: 30, continue_at_ms: Date.now() - 1000
              });
              const progHidden = document.querySelector("#capture-assistant-progress").classList.contains("hidden");

              // 3. Inspector renders .insp-hero, leaf #insp-status-val without empty (), and #insp-quota-block
              api.state.inspectedId = "dl1";
              api.renderInspector(true);
              const inspHtml = document.querySelector("#inspector-body").innerHTML;
              const statusTxt = document.querySelector("#insp-status-val").textContent;
              const hasEmptyParens = inspHtml.includes("()");
              const hasQuotaBlock = inspHtml.includes('id="insp-quota-block"');
              const hasHero = inspHtml.includes('class="insp-hero"');

              // 4. Toast carries role + close button + progress bar
              api.handleBackendEvent("toast", { title: "Saved", message: "All good", type: "success" });
              const toastEl = document.querySelector("#toast-stack .toast");
              const toastRole = toastEl ? toastEl.getAttribute("role") : "";
              const hasToastClose = !!(toastEl && toastEl.querySelector(".toast-close"));
              const hasToastProg = !!(toastEl && toastEl.querySelector(".toast-progress-bar"));

              return { keptCollapsed, progHidden, statusTxt, hasEmptyParens, hasQuotaBlock, hasHero, toastRole, hasToastClose, hasToastProg };
            })()""",
        )
        self.assertTrue(res["keptCollapsed"])
        self.assertTrue(res["progHidden"])
        self.assertEqual(res["statusTxt"], "PAUSED")
        self.assertFalse(res["hasEmptyParens"])
        self.assertTrue(res["hasQuotaBlock"])
        self.assertTrue(res["hasHero"])
        self.assertEqual(res["toastRole"], "status")
        self.assertTrue(res["hasToastClose"])
        self.assertTrue(res["hasToastProg"])


if __name__ == "__main__":
    unittest.main()
