# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""End-to-end HTTP engine integration tests using real local HTTP servers (no mocked httpx)."""

from __future__ import annotations

import hashlib
import http.cookiejar
import http.server
import os
import re
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

from aether_dl.bridge import Bridge
from aether_dl.downloader import CHUNK_THRESHOLD_BYTES
from aether_dl.models import DownloadItem, GrabbedItem
from aether_dl.net_utils import probe_http
from tests.helpers import local_http_server, managed_download_manager, wait_for_status


class HttpEngineIntegrationTests(unittest.TestCase):
    def test_stream_first_multi_chunk_handoff_downshifts_cleanly_without_truncation_loop(self) -> None:
        """If Stream-First spawns multi-chunk, hits a worker error, and hands off to _execute_multi_chunk_with_stepdown
        where the server then rejects Range with 200 OK (_DownshiftToSingleStream), the download MUST seamlessly
        fall back to single-stream and match SHA-256 — never looping into O_TRUNC or failing with an empty error."""
        payload = os.urandom(CHUNK_THRESHOLD_BYTES + 256 * 1024)
        expected_sha = hashlib.sha256(payload).hexdigest()
        state = {"range_reqs": 0, "full_gets": 0, "phase": "stream_first"}
        lock = threading.Lock()

        class _HandoffHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                rng = self.headers.get("Range")
                if not rng:
                    with lock:
                        state["full_gets"] += 1
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(payload)))
                    self.send_header("Accept-Ranges", "bytes")
                    self.end_headers()
                    # Stream moderately so Stream-First has time to launch Range probe & activate multi-chunk
                    off = 0
                    step = 32768
                    while off < len(payload):
                        try:
                            self.wfile.write(payload[off : off + step])
                            self.wfile.flush()
                        except OSError:
                            return
                        off += step
                        time.sleep(0.004)
                    return

                with lock:
                    state["range_reqs"] += 1
                    r_num = state["range_reqs"]
                    phase = state["phase"]

                m = re.match(r"bytes=(\d+)-(\d*)", rng)
                start = int(m.group(1)) if m else 0
                end = int(m.group(2)) if (m and m.group(2)) else (len(payload) - 1)
                end = min(end, len(payload) - 1)

                if r_num == 1:
                    # 1st Range request (Stream-First tail probe): succeed with 206 -> activates multi_active=True!
                    chunk = payload[start : end + 1]
                    self.send_response(206)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Range", f"bytes {start}-{end}/{len(payload)}")
                    self.send_header("Content-Length", str(len(chunk)))
                    self.end_headers()
                    # Fail mid-body after 64KB so worker_errors triggers handoff to _execute_multi_chunk_with_stepdown!
                    try:
                        self.wfile.write(chunk[: min(65536, len(chunk))])
                        self.wfile.flush()
                    except OSError:
                        pass
                    with lock:
                        state["phase"] = "reject_range_200"
                    return

                if phase == "reject_range_200" or r_num >= 2:
                    # During resumed multi-chunk handoff, server stops honoring Range and sends 200 OK ->
                    # triggers _DownshiftToSingleStream(preserve_range=False)!
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    try:
                        self.wfile.write(payload)
                        self.wfile.flush()
                    except OSError:
                        pass

        with local_http_server(_HandoffHandler) as (_srv, _port, base_url):
            with managed_download_manager(settings_overrides={"chunks_per_download": 3}) as (tmp, _db, _cfg, mgr):
                item = DownloadItem(
                    url=f"{base_url}/handoff.bin",
                    filename="handoff.bin",
                    save_dir=str(tmp),
                    total_bytes=0,  # forces Stream-First path!
                    supports_range=False,
                )
                mgr.enqueue_items([item])
                final = wait_for_status(mgr, item.id, ("completed", "failed"), timeout=15.0)
                self.assertEqual(final["status"], "completed", f"Unexpected failure: {final.get('error')!r}")
                out_file = tmp / "handoff.bin"
                self.assertTrue(out_file.exists())
                self.assertEqual(hashlib.sha256(out_file.read_bytes()).hexdigest(), expected_sha)
                # Ensure it did NOT loop back into Stream-First's O_TRUNC retry 4+ times
                self.assertLessEqual(state["full_gets"], 2)

    def test_if_range_mismatch_remote_file_grew_and_shrank(self) -> None:
        """If-Range 200 OK mismatch on resume must refresh total_bytes & ETag whether remote file grew,
        shrank (still multi-chunk), or shrank below CHUNK_THRESHOLD_BYTES (single-stream fallback)."""
        v1 = b"A" * (CHUNK_THRESHOLD_BYTES + 256 * 1024)
        v2_larger = b"B" * (CHUNK_THRESHOLD_BYTES + 900 * 1024)
        v2_smaller_mc = b"C" * (CHUNK_THRESHOLD_BYTES + 64 * 1024)
        v2_tiny = b"D" * (200 * 1024)

        for label, new_payload in [
            ("grew", v2_larger),
            ("shrank_mc", v2_smaller_mc),
            ("shrank_below_threshold", v2_tiny),
        ]:
            with self.subTest(case=label):
                cur = {"data": new_payload, "etag": '"v2-fresh"', "saw_mismatch": False}

                class _IfRangeHandler(http.server.BaseHTTPRequestHandler):
                    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                        return

                    def do_GET(self) -> None:  # noqa: N802
                        data = cur["data"]
                        etag = cur["etag"]
                        rng = self.headers.get("Range")
                        if_rng = self.headers.get("If-Range")
                        if rng and if_rng and if_rng != etag:
                            cur["saw_mismatch"] = True
                            self.send_response(200)
                            self.send_header("Accept-Ranges", "bytes")
                            self.send_header("ETag", etag)
                            self.send_header("Content-Length", str(len(data)))
                            self.end_headers()
                            try:
                                self.wfile.write(data[:65536])
                            except OSError:
                                pass
                            return
                        if rng:
                            m = re.match(r"bytes=(\d+)-(\d*)", rng)
                            start = int(m.group(1)) if m else 0
                            end = int(m.group(2)) if (m and m.group(2)) else (len(data) - 1)
                            end = min(end, len(data) - 1)
                            chunk = data[start : end + 1]
                            self.send_response(206)
                            self.send_header("Accept-Ranges", "bytes")
                            self.send_header("ETag", etag)
                            self.send_header("Content-Range", f"bytes {start}-{end}/{len(data)}")
                            self.send_header("Content-Length", str(len(chunk)))
                            self.end_headers()
                            self.wfile.write(chunk)
                            return
                        self.send_response(200)
                        self.send_header("Accept-Ranges", "bytes")
                        self.send_header("ETag", etag)
                        self.send_header("Content-Length", str(len(data)))
                        self.end_headers()
                        self.wfile.write(data)

                with local_http_server(_IfRangeHandler) as (_srv, _port, base_url):
                    with managed_download_manager(settings_overrides={"chunks_per_download": 3}) as (tmp, _db, _cfg, mgr):
                        # Seed a paused mid-way multi-chunk transfer with old v1 size & ETag
                        part = tmp / f"{label}.bin.aetherpart"
                        part.write_bytes(b"\x00" * len(v1))
                        mid = len(v1) // 2
                        item = DownloadItem(
                            url=f"{base_url}/{label}.bin",
                            filename=f"{label}.bin",
                            save_dir=str(tmp),
                            total_bytes=len(v1),
                            downloaded_bytes=65536,
                            supports_range=True,
                            etag='"v1-stale"',
                            chunks=[
                                {"id": 0, "start": 0, "end": mid - 1, "current": 65536},
                                {"id": 1, "start": mid, "end": len(v1) - 1, "current": mid},
                            ],
                            status="queued",
                        )
                        mgr.enqueue_items([item])
                        final = wait_for_status(mgr, item.id, ("completed", "failed"), timeout=12.0)
                        self.assertTrue(cur["saw_mismatch"])
                        self.assertEqual(final["status"], "completed", f"{label} failed: {final.get('error')}")
                        out_bytes = (tmp / f"{label}.bin").read_bytes()
                        self.assertEqual(len(out_bytes), len(new_payload))
                        self.assertEqual(out_bytes, new_payload)
                        self.assertEqual(final["total_bytes"], len(new_payload))

    def test_single_stream_416_oversized_part_restarts_cleanly_and_exact_part_completes(self) -> None:
        """HTTP 416 with an oversized stale .aetherpart must NOT promote corrupted bytes; exact size promotes cleanly."""
        real_data = b"REAL-PAYLOAD-" * 4000  # 52,000 bytes
        reqs: list[str | None] = []

        class _Range416Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                rng = self.headers.get("Range")
                reqs.append(rng)
                if rng:
                    m = re.match(r"bytes=(\d+)-", rng)
                    start = int(m.group(1)) if m else 0
                    if start >= len(real_data):
                        self.send_response(416)
                        self.send_header("Content-Range", f"bytes */{len(real_data)}")
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                self.send_response(200)
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Length", str(len(real_data)))
                self.end_headers()
                self.wfile.write(real_data)

        with local_http_server(_Range416Handler) as (_srv, _port, base_url):
            with managed_download_manager(settings_overrides={"chunks_per_download": 1}) as (tmp, _db, _cfg, mgr):
                # 1. Oversized stale .aetherpart (80,000 bytes > 52,000 bytes)
                oversized_part = tmp / "shrunk.bin.aetherpart"
                oversized_part.write_bytes(b"CORRUPT" * 12000)
                it1 = DownloadItem(
                    url=f"{base_url}/shrunk.bin",
                    filename="shrunk.bin",
                    save_dir=str(tmp),
                    total_bytes=0,
                    downloaded_bytes=oversized_part.stat().st_size,
                    supports_range=True,
                )
                mgr.enqueue_items([it1])
                fin1 = wait_for_status(mgr, it1.id, ("completed", "failed"), timeout=10.0)
                self.assertEqual(fin1["status"], "completed", fin1.get("error"))
                self.assertEqual((tmp / "shrunk.bin").read_bytes(), real_data)

                # 2. Exact-size .aetherpart promotes cleanly on 416 without full re-download
                reqs.clear()
                exact_part = tmp / "exact.bin.aetherpart"
                exact_part.write_bytes(real_data)
                it2 = DownloadItem(
                    url=f"{base_url}/exact.bin",
                    filename="exact.bin",
                    save_dir=str(tmp),
                    total_bytes=0,
                    downloaded_bytes=len(real_data),
                    supports_range=True,
                )
                mgr.enqueue_items([it2])
                fin2 = wait_for_status(mgr, it2.id, ("completed", "failed"), timeout=10.0)
                self.assertEqual(fin2["status"], "completed", fin2.get("error"))
                self.assertEqual((tmp / "exact.bin").read_bytes(), real_data)
                self.assertEqual(len(reqs), 1)

    def test_debrid_redownload_for_non_file_host_reresolves_via_debrid(self) -> None:
        """Re-downloading a Debrid Direct item from a domain outside FILE_HOST_DOMAINS must re-resolve
        via unrestrict_link instead of silently downloading the hoster's raw HTML webpage."""
        real_binary = b"\x89PNG\r\n\x1a\n" + (b"DEBRID-DATA" * 500)

        class _DebridTestHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/hoster-page":
                    body = b"<html><body>Please buy premium!</body></html>"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(real_binary)))
                    self.end_headers()
                    self.wfile.write(real_binary)

        with local_http_server(_DebridTestHandler) as (_srv, _port, base_url):
            with managed_download_manager(
                settings_overrides={
                    "chunks_per_download": 1,
                    "debrid_provider": "realdebrid",
                    "debrid_api_key": "test-key-123",
                }
            ) as (tmp, db, cfg, mgr):
                # Completed Debrid item whose orig URL is NOT in FILE_HOST_DOMAINS
                orig = DownloadItem(
                    url=f"{base_url}/hoster-page",
                    resolved_url=f"{base_url}/expired-cdn",
                    filename="movie.bin",
                    package_name="Debrid (Real-Debrid)",
                    save_dir=str(tmp),
                    engine="http",
                    quality_label="Debrid Direct",
                    status="completed",
                )
                with mgr._lock:
                    mgr._items[orig.id] = orig
                    db.upsert_download(orig)

                bridge = Bridge(MagicMock(), db, mgr, cfg)
                fresh_item = GrabbedItem(
                    url=orig.url,
                    resolved_url=f"{base_url}/fresh-debrid-cdn/movie.bin",
                    filename="movie.bin",
                    size_bytes=len(real_binary),
                    supports_range=True,
                    speed_tier="debrid",
                    status="ready",
                )
                with patch("aether_dl.debrid.unrestrict_link", return_value=fresh_item) as mock_unrestrict:
                    res = bridge._execute_action("download_redownload", {"id": orig.id})
                    new_id = res["id"]
                    fin = wait_for_status(mgr, new_id, ("completed", "failed"), timeout=10.0)
                    self.assertEqual(fin["status"], "completed", fin.get("error"))
                    mock_unrestrict.assert_called_once_with("realdebrid", "test-key-123", orig.url)
                    out = tmp / fin["filename"]
                    self.assertEqual(out.read_bytes(), real_binary)

    def test_curl_cffi_fallback_forwards_cookiejar_cookies(self) -> None:
        """_try_curl_cffi_stream must forward CookieJar cookies to curl_cffi Session when triggered on HTTP 403."""
        captured: dict[str, Any] = {"jar_set": [], "get_kwargs": None}

        class _FakeCookieStore:
            def set(self, name: str, value: str, domain: str = "", path: str = "/", secure: bool = False) -> None:
                captured["jar_set"].append((name, value, domain, path, secure))

        class _FakeResp:
            status_code = 200
            headers = {"content-length": "11", "content-type": "application/octet-stream"}

            def iter_content(self, chunk_size: int = 65536):
                yield b"HELLO-CFFI!"

        class _FakeSession:
            def __init__(self, impersonate: str = "chrome") -> None:
                self.cookies = _FakeCookieStore()

            def __enter__(self) -> "_FakeSession":
                return self

            def __exit__(self, *args: object) -> None:
                return None

            def get(self, url: str, **kwargs: Any) -> _FakeResp:
                captured["get_kwargs"] = kwargs
                return _FakeResp()

        fake_curl_pkg = types.ModuleType("curl_cffi")
        fake_curl_req = types.ModuleType("curl_cffi.requests")
        fake_curl_req.Session = _FakeSession  # type: ignore[attr-defined]
        fake_curl_pkg.requests = fake_curl_req  # type: ignore[attr-defined]

        jar = http.cookiejar.CookieJar()
        ck = http.cookiejar.Cookie(
            version=0, name="cf_clearance", value="tok999",
            port=None, port_specified=False,
            domain=".example.com", domain_specified=True, domain_initial_dot=True,
            path="/", path_specified=True, secure=True, expires=int(time.time()) + 3600,
            discard=False, comment=None, comment_url=None, rest={}, rfc2109=False,
        )
        jar.set_cookie(ck)

        with managed_download_manager() as (tmp, _db, _cfg, mgr):
            it = DownloadItem(url="https://example.com/file.bin", filename="file.bin", save_dir=str(tmp))
            with mgr._lock:
                mgr._items[it.id] = it
            part = tmp / "file.bin.aetherpart"
            with patch.dict(sys.modules, {"curl_cffi": fake_curl_pkg, "curl_cffi.requests": fake_curl_req}):
                ok, _pp = mgr._try_curl_cffi_stream(
                    it.id,
                    "https://example.com/file.bin",
                    {"User-Agent": "UA"},
                    part,
                    0,
                    lambda: False,
                    "",
                    True,
                    [0],
                    [False],
                    cookies=jar,
                )
            self.assertTrue(ok)
            self.assertEqual(part.read_bytes(), b"HELLO-CFFI!")
            self.assertIn(("cf_clearance", "tok999", ".example.com", "/", True), captured["jar_set"])

            # Plain http:// URL loads Secure cookies into libcurl's jar with secure=True so libcurl
            # withholds them on HTTP and forwards them cleanly across http -> https redirects.
            captured["jar_set"].clear()
            with patch.dict(sys.modules, {"curl_cffi": fake_curl_pkg, "curl_cffi.requests": fake_curl_req}):
                ok2, _pp2 = mgr._try_curl_cffi_stream(
                    it.id,
                    "http://example.com/file.bin",
                    {"User-Agent": "UA"},
                    part,
                    0,
                    lambda: False,
                    "",
                    True,
                    [0],
                    [False],
                    cookies=jar,
                )
            self.assertTrue(ok2)
            self.assertIn(("cf_clearance", "tok999", ".example.com", "/", True), captured["jar_set"])

    def test_ytdlp_progress_updates_last_progress_ts(self) -> None:
        """_download_ytdlp progress_hook must update _last_progress_ts so scheduler stall decay works."""
        with managed_download_manager() as (tmp, _db, _cfg, mgr):
            it = DownloadItem(
                url="https://youtube.com/watch?v=test123",
                filename="vid.mp4",
                save_dir=str(tmp),
                engine="ytdlp",
            )
            with mgr._lock:
                mgr._items[it.id] = it
            out_file = tmp / "vid.mp4"

            class _FakeYDL:
                def __init__(self, opts: dict[str, Any]) -> None:
                    self._hooks = opts.get("progress_hooks") or []

                def __enter__(self) -> "_FakeYDL":
                    return self

                def __exit__(self, *args: object) -> None:
                    return None

                def extract_info(self, url: str, download: bool = True) -> dict[str, Any]:
                    for h in self._hooks:
                        h({"status": "downloading", "downloaded_bytes": 5000, "total_bytes": 10000, "speed": 1000.0, "eta": 5, "filename": str(out_file)})
                        h({"status": "finished", "total_bytes": 10000, "filename": str(out_file)})
                    out_file.write_bytes(b"mp4bytes")
                    return {"id": "test123"}

            fake_ytdlp = types.SimpleNamespace(YoutubeDL=_FakeYDL)
            with patch("aether_dl.downloader.yt_dlp", fake_ytdlp):
                res_path = mgr._download_ytdlp(it.id, threading.Event(), threading.Event())
            self.assertEqual(res_path, out_file)
            self.assertGreater(mgr._last_progress_ts.get(it.id, 0.0), 0.0)

    def test_probe_http_range_merge_preserves_has_content_disposition(self) -> None:
        """When HEAD omits Accept-Ranges and Content-Disposition but Range GET returns Content-Disposition,
        probe_http must preserve has_content_disposition=True and the authoritative filename."""
        class _ProbeCDHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_HEAD(self) -> None:  # noqa: N802
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", "4096")
                self.end_headers()

            def do_GET(self) -> None:  # noqa: N802
                self.send_response(206)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Range", "bytes 0-0/4096")
                self.send_header("Content-Length", "1")
                self.send_header("Content-Disposition", 'inline; filename="exact_release.tar.gz"')
                self.end_headers()
                self.wfile.write(b"x")

        with local_http_server(_ProbeCDHandler) as (_srv, _port, base_url):
            info = probe_http(f"{base_url}/opaque-id-123")
            self.assertTrue(info["supports_range"])
            self.assertTrue(info["has_content_disposition"])
            self.assertEqual(info["filename"], "exact_release.tar.gz")

    def test_v150_dynamic_tail_splitting_and_fast_preallocate(self) -> None:
        """Dynamic tail-splitting steals remaining bytes from a straggler chunk and produces byte-exact SHA-256."""
        from aether_dl.downloader import _fast_preallocate, _try_bisect_straggler

        payload = os.urandom(3 * 1024 * 1024 + 137)  # > 3 MiB so bisect triggers (>= 2 MiB remaining)
        expected_sha = hashlib.sha256(payload).hexdigest()

        # 1. Unit test _try_bisect_straggler directly
        chunks = [
            {"id": 0, "start": 0, "end": len(payload) - 1, "current": 128 * 1024},
            {"id": 1, "start": 0, "end": 100, "current": 101},
        ]
        new_idx = _try_bisect_straggler(chunks, min_split_bytes=1024 * 1024)
        self.assertEqual(new_idx, 2)
        self.assertEqual(chunks[0]["end"] + 1, chunks[2]["start"])
        self.assertEqual(chunks[2]["end"], len(payload) - 1)
        self.assertEqual(len(chunks), 3)

        # 2. _fast_preallocate sizes file cleanly to exact length
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "prealloc.bin"
            fd = os.open(str(p), os.O_CREAT | os.O_RDWR | os.O_TRUNC, 0o644)
            try:
                _fast_preallocate(fd, 512 * 1024)
            finally:
                os.close(fd)
            self.assertEqual(p.stat().st_size, 512 * 1024)

        # 3. Full local Range server download with throttled first chunk verifies tail-splitting produces exact SHA-256
        req_counter = [0]
        counter_lock = threading.Lock()

        class _StragglerRangeHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_HEAD(self) -> None:  # noqa: N802
                self.send_response(200)
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Content-Type", "application/octet-stream")
                self.end_headers()

            def do_GET(self) -> None:  # noqa: N802
                with counter_lock:
                    req_counter[0] += 1
                    idx = req_counter[0]
                rng = self.headers.get("Range")
                if rng and rng.startswith("bytes="):
                    s_s, e_s = rng[6:].split("-", 1)
                    s = int(s_s)
                    e = int(e_s) if e_s else len(payload) - 1
                    body = payload[s : e + 1]
                    self.send_response(206)
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Content-Range", f"bytes {s}-{e}/{len(payload)}")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    # Slow down initial chunk slightly so sibling finishes and steals half!
                    step = 65536
                    for off in range(0, len(body), step):
                        try:
                            self.wfile.write(body[off : off + step])
                            self.wfile.flush()
                        except OSError:
                            return
                        if idx == 1 and off > 0:
                            time.sleep(0.008)
                else:
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)

        with local_http_server(_StragglerRangeHandler) as (_srv, _port, base_url):
            with managed_download_manager(settings_overrides={"chunks_per_download": 3, "max_concurrent": 2}) as (tmp, _db, _cfg, mgr):
                item = DownloadItem(
                    url=f"{base_url}/big_archive.bin",
                    filename="big_archive.bin",
                    save_dir=str(tmp),
                    total_bytes=len(payload),
                    supports_range=True,
                )
                mgr.enqueue_items([item])
                fin = wait_for_status(mgr, item.id, ("completed", "failed"), timeout=15.0)
                self.assertEqual(fin["status"], "completed", f"Unexpected error: {fin.get('error')!r}")
                out_path = tmp / "big_archive.bin"
                self.assertEqual(hashlib.sha256(out_path.read_bytes()).hexdigest(), expected_sha)

    def test_v150_token_bucket_speed_meter_redirect_cookies_and_db_batch(self) -> None:
        """Verify TokenBucketLimiter fast path, SpeedMeter EWMA, 302 cookie merging, quota unblock, and DB batch upsert."""
        from aether_dl.database import Database
        from aether_dl.downloader import SpeedMeter, TokenBucketLimiter
        from aether_dl.net_utils import merge_cookie_header_into_jar

        # 1. TokenBucketLimiter unlimited fast path
        lim = TokenBucketLimiter(0)
        t0 = time.monotonic()
        lim.consume(10_000_000, lambda: False)
        self.assertLess(time.monotonic() - t0, 0.1)

        # 2. SpeedMeter produces positive smoothed speed during active transfer
        sm = SpeedMeter()
        sm.add(256 * 1024)
        time.sleep(0.05)
        sm.add(256 * 1024)
        self.assertGreater(sm.sample(), 0.0)

        # 3. merge_cookie_header_into_jar moves Cookie header into httpx.Cookies scoped to site domain
        clean_hdrs, ck_jar = merge_cookie_header_into_jar(
            {"Cookie": "sid=xyz999; b=updated", "User-Agent": "AetherDL"},
            None,
            "https://cdn.example.com/file.bin",
        )
        self.assertNotIn("Cookie", clean_hdrs)
        self.assertEqual(clean_hdrs.get("User-Agent"), "AetherDL")
        self.assertIsNotNone(ck_jar)
        assert ck_jar is not None
        self.assertEqual(ck_jar.get("sid", domain=".example.com"), "xyz999")
        self.assertEqual(ck_jar.get("b", domain=".example.com"), "updated")

        # 4. Database batch upsert and lightweight progress update
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "batch.db")
            try:
                it1 = DownloadItem(
                    url="https://ex/1",
                    filename="a.bin",
                    save_dir=tmp,
                    total_bytes=1000,
                    status="downloading",
                )
                it2 = DownloadItem(
                    url="https://ex/2",
                    filename="b.bin",
                    save_dir=tmp,
                    total_bytes=2000,
                    status="completed",
                )
                db.upsert_downloads_batch([it1, it2])
                db.update_download_progress(
                    it1.id,
                    total_bytes=1000,
                    downloaded_bytes=500,
                    speed_bps=250.0,
                    eta_seconds=2,
                    status="downloading",
                )
                # Guard: stale progress ticks must never overwrite completed/paused/queued rows
                db.update_download_progress(
                    it2.id,
                    total_bytes=2000,
                    downloaded_bytes=123,
                    speed_bps=99.0,
                    eta_seconds=5,
                    status="downloading",
                )
                loaded = {x.id: x for x in db.get_all_downloads()}
                self.assertEqual(loaded[it1.id].downloaded_bytes, 500)
                self.assertEqual(loaded[it1.id].status, "downloading")
                self.assertEqual(loaded[it2.id].filename, "b.bin")
                self.assertEqual(loaded[it2.id].status, "completed")
                self.assertEqual(loaded[it2.id].downloaded_bytes, 0)
            finally:
                db.close()

        # 5. clear_host_cooldown unblocks paused quota-waiting downloads
        with managed_download_manager() as (tmp, db, _cfg, mgr):
            it = DownloadItem(
                url="https://mega.nz/file/abc#key",
                filename="mega.bin",
                save_dir=str(tmp),
                engine="mega",
                status="paused",
                host_key="mega.nz",
                quota_reset_at=time.time() + 3600,
            )
            with mgr._lock:
                mgr._items[it.id] = it
                db.upsert_download(it)
            with patch.object(mgr, "_run_worker"):
                count = mgr.clear_host_cooldown("mega.nz")
            self.assertEqual(count, 1)
            self.assertEqual(mgr._items[it.id].quota_reset_at, 0.0)
            self.assertIn(mgr._items[it.id].status, ("queued", "downloading"))

    def test_v150_mega_parallel_range_aes_ctr_decryption(self) -> None:
        """MEGA parallel Range download decrypts multi-segment AES-CTR blocks into byte-exact plaintext."""
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from aether_dl.mega_engine import _stream_mega_parallel

        key = os.urandom(16)
        nonce = os.urandom(8)
        iv = nonce + b"\x00" * 8
        plaintext = os.urandom(2 * 1024 * 1024 + 777)  # 2 MiB + odd tail bytes (non-block-aligned!)
        enc = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
        ciphertext = enc.update(plaintext) + enc.finalize()
        expected_sha = hashlib.sha256(plaintext).hexdigest()

        range_requests = [0]

        class _MegaCdnHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                rng = self.headers.get("Range")
                if rng and rng.startswith("bytes="):
                    range_requests[0] += 1
                    s_s, e_s = rng[6:].split("-", 1)
                    s = int(s_s)
                    e = int(e_s) if e_s else len(ciphertext) - 1
                    chunk = ciphertext[s : e + 1]
                    self.send_response(206)
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Content-Range", f"bytes {s}-{e}/{len(ciphertext)}")
                    self.send_header("Content-Length", str(len(chunk)))
                    self.end_headers()
                    self.wfile.write(chunk)
                else:
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(ciphertext)))
                    self.end_headers()
                    self.wfile.write(ciphertext)

        with local_http_server(_MegaCdnHandler) as (_srv, _port, base_url):
            with tempfile.TemporaryDirectory() as tmp:
                part_path = Path(tmp) / "mega_parallel.part"
                progress_bytes = [0]
                ok = _stream_mega_parallel(
                    dl_url=f"{base_url}/mega_blob",
                    aes_key=key,
                    iv_nonce=nonce,
                    part_path=part_path,
                    total_size=len(ciphertext),
                    num_chunks=4,
                    consume_rate=lambda _n, _s: None,
                    should_stop=lambda: False,
                    on_chunk=lambda written, _t: progress_bytes.__setitem__(0, written),
                )
                self.assertTrue(ok)
                self.assertGreaterEqual(range_requests[0], 2)
                self.assertEqual(progress_bytes[0], len(plaintext))
                self.assertEqual(hashlib.sha256(part_path.read_bytes()).hexdigest(), expected_sha)

    def test_v150_adversarial_truncation_guards_cookies_and_7z_password(self) -> None:
        """MEGA 509 & multi->single HTTP downshift truncate preallocated files; localhost cookies & 7z header errors work."""
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from aether_dl.downloader import extract_archive
        from aether_dl.mega_engine import MegaQuotaExceeded, _stream_mega_parallel
        from aether_dl.net_utils import _cookie_scope_domain, merge_cookie_header_into_jar

        # 1. 7-Zip encrypted headers error MUST keep trying subsequent saved passwords (never short-circuit!)
        import subprocess as _sp

        with tempfile.TemporaryDirectory() as tmp7z:
            arch = Path(tmp7z) / "locked.7z"
            arch.write_bytes(b"7z\xbc\xaf\x27\x1c" + b"\x00" * 32)
            seen_cmds: list[list[str]] = []

            def _fake_run_ext(cmd: list[str], **_kwargs: object) -> None:
                seen_cmds.append(list(cmd))
                if any(arg == "-pcorrect_pw" for arg in cmd):
                    out_arg = next((arg[2:] for arg in cmd if arg.startswith("-o")), tmp7z)
                    Path(out_arg).mkdir(parents=True, exist_ok=True)
                    (Path(out_arg) / "payload.txt").write_text("ok", encoding="utf-8")
                    return
                raise _sp.CalledProcessError(
                    2,
                    cmd,
                    output=b"",
                    stderr=b"ERROR: locked.7z : Headers Error in encrypted archive. Wrong password?",
                )

            with (
                patch("aether_dl.downloader.find_7z", return_value="/usr/bin/7z"),
                patch("aether_dl.downloader._run_extractor_cmd", side_effect=_fake_run_ext),
            ):
                out_dir = extract_archive(arch, passwords=["wrong_pw", "correct_pw"])
            self.assertIsNotNone(out_dir)
            assert out_dir is not None
            self.assertTrue((out_dir / "payload.txt").is_file())
            self.assertGreaterEqual(len(seen_cmds), 3)  # empty pw + wrong_pw + correct_pw

        # 2. Single-label host & IPv6 cookie scoping
        self.assertEqual(_cookie_scope_domain("localhost"), "localhost.local")
        self.assertEqual(_cookie_scope_domain("::1"), "[::1].local")
        hdrs, jar = merge_cookie_header_into_jar({"Cookie": "tok=ok"}, None, "http://localhost:8080/dl.bin")
        self.assertNotIn("Cookie", hdrs)
        self.assertIsNotNone(jar)
        assert jar is not None
        self.assertEqual(jar.get("tok", domain="localhost.local"), "ok")

        # 3. MEGA HTTP 509 mid-download truncates preallocated .aetherpart to contiguous prefix (< total)
        key = os.urandom(16)
        nonce = os.urandom(8)
        iv = nonce + b"\x00" * 8
        plaintext = os.urandom(2 * 1024 * 1024)
        ciphertext = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor().update(plaintext)

        class _Mega509Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                rng = self.headers.get("Range") or ""
                if rng.startswith("bytes=0-"):
                    # Serve first 64 KiB then abort with 509 on remaining segments
                    part = ciphertext[:65536]
                    self.send_response(206)
                    self.send_header("Content-Range", f"bytes 0-{len(part) - 1}/{len(ciphertext)}")
                    self.send_header("Content-Length", str(len(part)))
                    self.end_headers()
                    self.wfile.write(part)
                    return
                self.send_response(509)
                self.send_header("X-MEGA-Time-Left", "600")
                self.send_header("Content-Length", "0")
                self.end_headers()

        with local_http_server(_Mega509Handler) as (_srv, _port, base_url):
            with tempfile.TemporaryDirectory() as tmp:
                part_path = Path(tmp) / "mega_509.aetherpart"
                with self.assertRaises(MegaQuotaExceeded):
                    _stream_mega_parallel(
                        dl_url=f"{base_url}/blob",
                        aes_key=key,
                        iv_nonce=nonce,
                        part_path=part_path,
                        total_size=len(ciphertext),
                        num_chunks=2,
                        consume_rate=lambda _n, _s: None,
                        should_stop=lambda: False,
                        on_chunk=lambda _w, _t: None,
                    )
                # File MUST NOT remain at full preallocated 2 MiB!
                self.assertLess(part_path.stat().st_size, len(ciphertext))

        # 4. Multi-chunk preallocated .aetherpart resuming with chunks_per_download=1 truncates & finishes byte-exact
        payload = os.urandom(300_000)
        expected_sha = hashlib.sha256(payload).hexdigest()

        class _RangePayloadHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_HEAD(self) -> None:  # noqa: N802
                self.send_response(200)
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Content-Type", "application/octet-stream")
                self.end_headers()

            def do_GET(self) -> None:  # noqa: N802
                rng = self.headers.get("Range")
                if rng and rng.startswith("bytes="):
                    s_s, e_s = rng[6:].split("-", 1)
                    s = int(s_s)
                    e = int(e_s) if e_s else len(payload) - 1
                    chunk = payload[s : e + 1]
                    self.send_response(206)
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Content-Range", f"bytes {s}-{e}/{len(payload)}")
                    self.send_header("Content-Length", str(len(chunk)))
                    self.send_header("Content-Type", "application/octet-stream")
                    self.end_headers()
                    self.wfile.write(chunk)
                else:
                    self.send_response(200)
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Content-Length", str(len(payload)))
                    self.send_header("Content-Type", "application/octet-stream")
                    self.end_headers()
                    self.wfile.write(payload)

        with local_http_server(_RangePayloadHandler) as (_srv, _port, base_url):
            with managed_download_manager() as (tmp, db, _cfg, mgr):
                mgr.settings.chunks_per_download = 1
                part = tmp / "downshift.bin.aetherpart"
                # Simulate a preallocated 2-chunk .aetherpart where chunk 0 wrote 100k and chunk 1 wrote 50k at 150k..200k
                raw_part = bytearray(len(payload))
                raw_part[:100_000] = payload[:100_000]
                raw_part[150_000:200_000] = payload[150_000:200_000]
                part.write_bytes(bytes(raw_part))
                it = DownloadItem(
                    url=f"{base_url}/downshift.bin",
                    resolved_url=f"{base_url}/downshift.bin",
                    filename="downshift.bin",
                    save_dir=str(tmp),
                    engine="http",
                    total_bytes=len(payload),
                    downloaded_bytes=150_000,
                    supports_range=True,
                    chunks=[
                        {"id": 0, "start": 0, "end": 149_999, "current": 100_000},
                        {"id": 1, "start": 150_000, "end": 299_999, "current": 200_000},
                    ],
                    status="paused",
                )
                with mgr._lock:
                    mgr._items[it.id] = it
                    db.upsert_download(it)
                mgr.resume(it.id)
                deadline = time.monotonic() + 10.0
                while time.monotonic() < deadline:
                    if mgr._items[it.id].status in ("completed", "failed"):
                        break
                    time.sleep(0.05)
                self.assertEqual(mgr._items[it.id].status, "completed")
                final_file = tmp / "downshift.bin"
                self.assertTrue(final_file.is_file())
                self.assertEqual(hashlib.sha256(final_file.read_bytes()).hexdigest(), expected_sha)

    def test_v150_pass2_db_transaction_quota_cache_mega_crash_recovery_and_http_guards(self) -> None:
        """Pass-2 regressions: DB 0-row cooldown prune leaves no open txn, quota cache never double-counts,
        MEGA crash recovery truncates preallocated .aetherpart to contiguous prefix, HTTP clears stale chunks
        when .aetherpart is missing, and _run_extractor_cmd preserves stderr tail."""
        import sys
        from aether_dl.downloader import _run_extractor_cmd
        from aether_dl.models import DownloadItem

        # 1. Zero-row cooldown prune must NOT leave SQLite connection in an open write transaction
        with managed_download_manager() as (tmp, db, _cfg, mgr):
            db._last_cooldown_prune = 0.0
            db.get_all_host_cooldowns()
            self.assertFalse(db._conn.in_transaction)

            # 2. Quota cache invalidation during concurrent cold-cache load never double-counts
            mgr.quotas._invalidate_cache()
            mgr.quotas.record_transfer("mega", 4096)
            _, usage1, _ = mgr.quotas._load_cached_state()
            self.assertEqual(usage1.get("mega"), 4096)
            mgr.quotas.record_transfer("mega", 1024)
            _, usage2, _ = mgr.quotas._load_cached_state()
            self.assertEqual(usage2.get("mega"), 5120)

            # 3. MEGA crash recovery: preallocated .aetherpart + saved chunks truncates to contiguous prefix
            mega_part = tmp / "mega_crash.bin.aetherpart"
            mega_part.write_bytes(b"A" * 1000 + b"\x00" * 9000)
            m_it = DownloadItem(
                url="https://mega.nz/file/FAKE#KEY",
                resolved_url="https://gfs.example/dl",
                filename="mega_crash.bin",
                save_dir=str(tmp),
                engine="mega",
                total_bytes=10_000,
                downloaded_bytes=2000,
                chunks=[
                    {"id": 0, "start": 0, "end": 4999, "current": 1000},
                    {"id": 1, "start": 5000, "end": 9999, "current": 6000},
                ],
                status="downloading",
            )
            with mgr._lock:
                mgr._items[m_it.id] = m_it
                db.upsert_download(m_it)
            observed_sizes: list[int] = []

            def _fake_stream_mega(_u, _r, ppath, **_kw):
                observed_sizes.append(ppath.stat().st_size if ppath.exists() else -1)
                ppath.write_bytes(b"DONE")
                return ppath

            with patch("aether_dl.downloader.stream_mega_file", side_effect=_fake_stream_mega):
                mgr._download_mega(m_it.id, threading.Event(), threading.Event())
            self.assertEqual(observed_sizes, [1000])
            self.assertEqual(mgr._items[m_it.id].chunks, [])

            # 4. HTTP resume with missing .aetherpart clears stale item.chunks & downloaded_bytes
            stale_it = DownloadItem(
                url="http://127.0.0.1:1/missing.bin",
                resolved_url="http://127.0.0.1:1/missing.bin",
                filename="missing.bin",
                save_dir=str(tmp),
                engine="http",
                total_bytes=50_000,
                downloaded_bytes=12_345,
                chunks=[{"id": 0, "start": 0, "end": 49_999, "current": 12_345}],
                status="downloading",
            )
            with mgr._lock:
                mgr._items[stale_it.id] = stale_it
                db.upsert_download(stale_it)
            with patch.object(mgr, "_run_single_stream_http", side_effect=RuntimeError("stop-after-init")):
                mgr.settings.chunks_per_download = 1
                with self.assertRaises(RuntimeError):
                    mgr._download_http(stale_it.id, threading.Event(), threading.Event())
            self.assertEqual(mgr._items[stale_it.id].chunks, [])
            self.assertEqual(mgr._items[stale_it.id].downloaded_bytes, 0)

        # 5. _run_extractor_cmd preserves stderr tail (> 160 chars) so Wrong password is retained
        with self.assertRaises(RuntimeError) as ctx_err:
            _run_extractor_cmd(
                [
                    sys.executable,
                    "-c",
                    "import sys; sys.stderr.write('X' * 220 + ' ERROR: Wrong password?'); sys.exit(2)",
                ]
            )
        self.assertIn("Wrong password", str(ctx_err.exception))

    def test_v150_pass3_normalized_url_reresolve_zero_part_no_rename_mega_prealloc_fail_and_filename_adopt(self) -> None:
        """Pass-3 regressions: normalized share URLs still re-resolve & adopt placeholder filename,
        0-byte .aetherpart does not cause (1) rename, MEGA preallocate failure clears chunks,
        and Deep-Scanned MEGA items adopt decrypted real filename."""
        from aether_dl.mega_engine import _stream_mega_parallel
        from aether_dl.models import DownloadItem, GrabbedItem

        with managed_download_manager() as (tmp, db, _cfg, mgr):
            # 1. Normalized share URL (drive.google.com) still runs resolve_file_host + adopts real filename
            #    AND 0-byte leftover .aetherpart does NOT rename to (1)
            (tmp / "view.aetherpart").write_bytes(b"")
            gd_url = "https://drive.google.com/file/d/AbCdEf123456/view"
            gd_it = DownloadItem(
                url=gd_url,
                resolved_url=gd_url,
                filename="view",
                save_dir=str(tmp),
                engine="http",
                total_bytes=0,
                downloaded_bytes=0,
                status="downloading",
            )
            with mgr._lock:
                mgr._items[gd_it.id] = gd_it
                db.upsert_download(gd_it)
            fake_resolved = GrabbedItem(
                url=gd_url,
                resolved_url="https://drive.usercontent.google.com/download?id=AbCdEf123456&confirm=t",
                filename="RealArchive.zip",
                size_bytes=2048,
                supports_range=True,
                status="ready",
            )
            with (
                patch("aether_dl.downloader.resolve_file_host", return_value=[fake_resolved]) as res_mock,
                patch.object(mgr, "_run_single_stream_http", side_effect=RuntimeError("stop-after-resolve")),
            ):
                mgr.settings.chunks_per_download = 1
                with self.assertRaises(RuntimeError):
                    mgr._download_http(gd_it.id, threading.Event(), threading.Event())
            res_mock.assert_called_once()
            self.assertEqual(mgr._items[gd_it.id].filename, "RealArchive.zip")
            self.assertEqual(mgr._items[gd_it.id].category, "archive")
            self.assertFalse((tmp / "view.aetherpart").exists())

            # 2. Deep-Scanned MEGA item (resolved_url='', placeholder filename) adopts decrypted real filename
            m_it = DownloadItem(
                url="https://mega.nz/file/FAKEID#FAKEKEY",
                resolved_url="",
                filename="MEGA File",
                save_dir=str(tmp),
                engine="mega",
                total_bytes=0,
                downloaded_bytes=0,
                status="downloading",
            )
            with mgr._lock:
                mgr._items[m_it.id] = m_it
                db.upsert_download(m_it)
            fake_mega = GrabbedItem(
                url=m_it.url,
                resolved_url="https://gfs.example/dl",
                filename="DecryptedMod.7z",
                size_bytes=4096,
                engine="mega",
                status="ready",
            )
            seen_parts: list[str] = []

            def _fake_stream(_u, _r, ppath, **_kw):
                seen_parts.append(ppath.name)
                ppath.write_bytes(b"DATA")
                return ppath

            with (
                patch("aether_dl.downloader.resolve_mega_url", return_value=[fake_mega]),
                patch("aether_dl.downloader.stream_mega_file", side_effect=_fake_stream),
            ):
                final_p = mgr._download_mega(m_it.id, threading.Event(), threading.Event())
            self.assertEqual(final_p.name, "DecryptedMod.7z")
            self.assertEqual(seen_parts, ["DecryptedMod.7z.aetherpart"])
            self.assertEqual(mgr._items[m_it.id].category, "archive")

            # 3. _stream_mega_parallel clears chunks via on_chunks_update([], 0, total) if preallocate_fn fails
            chunk_events: list[list[dict[str, int]]] = []
            with self.assertRaises(OSError):
                _stream_mega_parallel(
                    dl_url="https://gfs.example/dl",
                    aes_key=b"\x01" * 16,
                    iv_nonce=b"\x02" * 8,
                    part_path=tmp / "fail_prealloc.aetherpart",
                    total_size=2 * 1024 * 1024,
                    num_chunks=2,
                    consume_rate=lambda _n, _s: None,
                    should_stop=lambda: False,
                    on_chunk=lambda _w, _t: None,
                    preallocate_fn=lambda _fd, _sz: (_ for _ in ()).throw(OSError("EOPNOTSUPP")),
                    on_chunks_update=lambda ch, _w, _t: chunk_events.append(ch),
                )
            self.assertGreaterEqual(len(chunk_events), 2)
            self.assertEqual(chunk_events[-1], [])

    def test_v150_pass4_torrent_retry_preserves_bytes_mega_url_guard_and_concurrent_placeholder_adopt(self) -> None:
        """Pass-4 regressions: torrent retry preserves downloaded_bytes, MEGA resolved_url==url still resolves,
        concurrent hostname placeholders still adopt resolved filename, and fresh multi-chunk prealloc error clears chunks."""
        from aether_dl.models import DownloadItem, GrabbedItem

        with managed_download_manager() as (tmp, db, _cfg, mgr):
            # 1. retry() and retry_failed() preserve downloaded_bytes for failed BitTorrent items
            t_it = DownloadItem(
                url="magnet:?xt=urn:btih:" + "a" * 40,
                filename="huge.iso",
                save_dir=str(tmp),
                engine="torrent",
                total_bytes=40_000_000_000,
                downloaded_bytes=35_000_000_000,
                status="failed",
                error="Transient RPC error",
            )
            with mgr._lock:
                mgr._items[t_it.id] = t_it
                db.upsert_download(t_it)
            mgr.retry(t_it.id)
            self.assertEqual(mgr._items[t_it.id].downloaded_bytes, 35_000_000_000)

            with mgr._lock:
                mgr._items[t_it.id].status = "failed"
            mgr.retry_failed()
            self.assertEqual(mgr._items[t_it.id].downloaded_bytes, 35_000_000_000)

            # 2. Concurrent unresolved 1fichier.com items (deduplicated to '1fichier (1).com') still adopt real filename
            sib = DownloadItem(
                url="https://1fichier.com/?part1token",
                resolved_url="https://1fichier.com/?part1token",
                filename="1fichier.com",
                save_dir=str(tmp),
                engine="http",
                status="downloading",
            )
            it2 = DownloadItem(
                url="https://1fichier.com/?part2token",
                resolved_url="https://1fichier.com/?part2token",
                filename="1fichier.com",
                save_dir=str(tmp),
                engine="http",
                total_bytes=0,
                status="downloading",
            )
            with mgr._lock:
                mgr._items[sib.id] = sib
                mgr._items[it2.id] = it2
                db.upsert_download(sib)
                db.upsert_download(it2)
            res2 = GrabbedItem(
                url=it2.url,
                resolved_url="https://a-12.1fichier.com/c2",
                filename="Release.part2.rar",
                size_bytes=2048,
                supports_range=True,
                status="ready",
            )
            with (
                patch("aether_dl.downloader.resolve_file_host", return_value=[res2]),
                patch.object(mgr, "_run_single_stream_http", side_effect=RuntimeError("stop-after-resolve")),
            ):
                mgr.settings.chunks_per_download = 1
                with self.assertRaises(RuntimeError):
                    mgr._download_http(it2.id, threading.Event(), threading.Event())
            self.assertEqual(mgr._items[it2.id].filename, "Release.part2.rar")
            self.assertEqual(mgr._items[it2.id].category, "archive")

            # 3. _download_mega with resolved_url == orig_url still calls resolve_mega_url & adopts real filename
            m_it = DownloadItem(
                url="https://mega.nz/file/FAKEID#FAKEKEY",
                resolved_url="https://mega.nz/file/FAKEID#FAKEKEY",
                filename="MEGA File",
                save_dir=str(tmp),
                engine="mega",
                total_bytes=4096,
                status="downloading",
            )
            with mgr._lock:
                mgr._items[m_it.id] = m_it
                db.upsert_download(m_it)
            fake_mega = GrabbedItem(
                url=m_it.url,
                resolved_url="https://gfs.example/real",
                filename="RealMega.zip",
                size_bytes=4096,
                engine="mega",
                status="ready",
            )
            with (
                patch("aether_dl.downloader.resolve_mega_url", return_value=[fake_mega]) as mega_res,
                patch("aether_dl.downloader.stream_mega_file", side_effect=lambda _u, _r, p, **_k: (p.write_bytes(b"OK"), p)[1]),
            ):
                fp = mgr._download_mega(m_it.id, threading.Event(), threading.Event())
            mega_res.assert_called_once()
            self.assertEqual(fp.name, "RealMega.zip")

            # 4. Fresh _run_multi_chunk_http preallocate failure clears chunks & unlinks 0-byte .aetherpart
            mc_it = DownloadItem(
                url="http://127.0.0.1:1/big.bin",
                resolved_url="http://127.0.0.1:1/big.bin",
                filename="big.bin",
                save_dir=str(tmp),
                engine="http",
                total_bytes=4 * 1024 * 1024,
                supports_range=True,
                status="downloading",
            )
            with mgr._lock:
                mgr._items[mc_it.id] = mc_it
                db.upsert_download(mc_it)
            mc_part = tmp / "big.bin.aetherpart"
            with (
                patch("aether_dl.downloader._fast_preallocate", side_effect=OSError("ENOSPC")),
                self.assertRaises(OSError),
            ):
                mgr._run_multi_chunk_http(
                    mc_it.id,
                    mc_it.url,
                    {},
                    mc_part,
                    mc_it.total_bytes,
                    4,
                    threading.Event(),
                    threading.Event(),
                    lambda: False,
                )
            self.assertEqual(mgr._items[mc_it.id].chunks, [])
            self.assertFalse(mc_part.exists())

    def test_v150_pass5_single_stream_if_range_200_unlinks_before_disk_error_and_cd_rename_no_orphan(self) -> None:
        """Pass-5 regressions: 200 OK If-Range mismatch unlinks stale v1 .aetherpart BEFORE _ensure_disk_space
        & ETag update (preventing v1+v2 corruption), and Content-Disposition rename unlinks stale .aetherpart
        without gratuitous (2) bump."""
        from aether_dl.downloader import _InsufficientDiskSpaceError
        from aether_dl.models import DownloadItem

        v2_body = b"B" * 2048

        class _V2Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                self.send_response(200)
                self.send_header("ETag", '"v2"')
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Disposition", 'attachment; filename="report.bin"')
                self.send_header("Content-Length", str(len(v2_body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(v2_body)

        with local_http_server(_V2Handler) as (_srv, _port, base_url):
            with managed_download_manager() as (tmp, db, _cfg, mgr):
                # 1. If-Range 200 OK followed by _InsufficientDiskSpaceError must already have unlinked stale v1 .aetherpart
                part1 = tmp / "payload.bin.aetherpart"
                part1.write_bytes(b"A" * 1024)
                it = DownloadItem(
                    url=f"{base_url}/get",
                    resolved_url=f"{base_url}/get",
                    filename="payload.bin",
                    save_dir=str(tmp),
                    engine="http",
                    total_bytes=2048,
                    downloaded_bytes=1024,
                    supports_range=True,
                    etag='"v1"',
                    status="downloading",
                )
                with mgr._lock:
                    mgr._items[it.id] = it
                    db.upsert_download(it)
                with (
                    patch("aether_dl.downloader._ensure_disk_space", side_effect=_InsufficientDiskSpaceError("No space")),
                    self.assertRaises(_InsufficientDiskSpaceError),
                ):
                    mgr._run_single_stream_http(
                        it.id, it.url, {}, part1, True, threading.Event(), threading.Event(), lambda: False
                    )
                self.assertFalse(part1.exists())
                self.assertEqual(mgr._items[it.id].downloaded_bytes, 0)

                # 2. Existing report.bin + stale report (1).bin.aetherpart receiving CD="report.bin" keeps report (1).bin (no (2) bump / orphan)
                (tmp / "report.bin").write_bytes(b"EXISTING")
                stale_part = tmp / "report (1).bin.aetherpart"
                stale_part.write_bytes(b"OLD_PARTIAL")
                it2 = DownloadItem(
                    url=f"{base_url}/get",
                    resolved_url=f"{base_url}/get",
                    filename="report (1).bin",
                    save_dir=str(tmp),
                    engine="http",
                    total_bytes=2048,
                    downloaded_bytes=11,
                    supports_range=False,
                    status="downloading",
                )
                with mgr._lock:
                    mgr._items[it2.id] = it2
                    db.upsert_download(it2)
                mgr._run_single_stream_http(
                    it2.id, it2.url, {}, stale_part, False, threading.Event(), threading.Event(), lambda: False
                )
                self.assertEqual(mgr._items[it2.id].filename, "report (1).bin")
                self.assertFalse((tmp / "report (2).bin.aetherpart").exists())
                self.assertEqual((tmp / "report (1).bin.aetherpart").read_bytes(), v2_body)

    def test_v150_pass6_chunked_200_clears_stale_total_bytes_and_fail_webkit_skips_extracting(self) -> None:
        """Pass-6 regressions: 200 OK restart without Content-Length resets stale total_bytes=0,
        and fail_webkit_download never corrupts an already-extracting archive to failed."""
        from aether_dl.downloader import _InsufficientDiskSpaceError
        from aether_dl.models import DownloadItem

        class _ChunkedV2Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                self.send_response(200)
                self.send_header("ETag", '"v2"')
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Transfer-Encoding", "chunked")
                self.send_header("Connection", "close")
                self.end_headers()
                payload = b"Z" * 2048
                self.wfile.write(f"{len(payload):x}\r\n".encode() + payload + b"\r\n0\r\n\r\n")

        with local_http_server(_ChunkedV2Handler) as (_srv, _port, base_url):
            with managed_download_manager() as (tmp, db, _cfg, mgr):
                part = tmp / "v2.bin.aetherpart"
                part.write_bytes(b"A" * 512)
                it = DownloadItem(
                    url=f"{base_url}/file",
                    resolved_url=f"{base_url}/file",
                    filename="v2.bin",
                    save_dir=str(tmp),
                    engine="http",
                    total_bytes=1024,
                    downloaded_bytes=512,
                    supports_range=True,
                    etag='"v1"',
                    status="downloading",
                )
                with mgr._lock:
                    mgr._items[it.id] = it
                    db.upsert_download(it)
                mgr._run_single_stream_http(
                    it.id, it.url, {}, part, True, threading.Event(), threading.Event(), lambda: False
                )
                # Stale v1 total_bytes=1024 must have been reset to 0 (not left at 1024!)
                self.assertEqual(mgr._items[it.id].total_bytes, 0)
                self.assertEqual(part.read_bytes(), b"Z" * 2048)

                # fail_webkit_download must ignore an archive already in status='extracting'
                ex_it = DownloadItem(
                    url="https://ex/a.zip",
                    filename="a.zip",
                    save_dir=str(tmp),
                    engine="webkit",
                    status="extracting",
                )
                with mgr._lock:
                    mgr._items[ex_it.id] = ex_it
                    db.upsert_download(ex_it)
                mgr.fail_webkit_download(ex_it.id, "Browser closed")
                self.assertEqual(mgr._items[ex_it.id].status, "extracting")

                # Pass-7 regression: _run_single_stream_http syncs CD-renamed part_path after mid-stream curl_cffi RuntimeError
                payload_full = b"0123456789ABCDEF" * 128  # 2048 bytes
                cffi_calls = [0]

                class _Always403Handler(http.server.BaseHTTPRequestHandler):
                    protocol_version = "HTTP/1.1"

                    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                        return

                    def do_GET(self) -> None:  # noqa: N802
                        self.send_response(403)
                        self.send_header("Content-Length", "0")
                        self.send_header("Connection", "close")
                        self.end_headers()

                def _fake_cffi(did, _u, _h, ppath, existing, *_a, **_kw):
                    cffi_calls[0] += 1
                    if cffi_calls[0] == 1:
                        # Simulate CD rename + partial write (1024B) + mid-stream RuntimeError!
                        renamed = ppath.parent / "real_cffi.bin.aetherpart"
                        with mgr._lock:
                            mgr._items[did].filename = "real_cffi.bin"
                            mgr._items[did].supports_range = True
                            mgr._active_part_paths[did] = renamed
                        renamed.write_bytes(payload_full[:1024])
                        raise RuntimeError("Incomplete curl_cffi stream")
                    # Attempt 2 MUST see renamed part_path and existing == 1024!
                    self.assertEqual(ppath.name, "real_cffi.bin.aetherpart")
                    self.assertEqual(existing, 1024)
                    with open(ppath, "ab") as fp:
                        fp.write(payload_full[1024:])
                    return True, ppath

                with local_http_server(_Always403Handler) as (_s403, _p403, base403):
                    it_cf = DownloadItem(
                        url=f"{base403}/dl",
                        resolved_url=f"{base403}/dl",
                        filename="guessed.bin",
                        save_dir=str(tmp),
                        engine="http",
                        total_bytes=len(payload_full),
                        status="downloading",
                    )
                    with mgr._lock:
                        mgr._items[it_cf.id] = it_cf
                        db.upsert_download(it_cf)
                    with (
                        patch.object(mgr, "_try_curl_cffi_stream", side_effect=_fake_cffi),
                        patch.object(mgr, "_sleep_interruptible"),
                    ):
                        mgr._run_single_stream_http(
                            it_cf.id, it_cf.url, {}, tmp / "guessed.bin.aetherpart", False, threading.Event(), threading.Event(), lambda: False
                        )
                    self.assertEqual(cffi_calls[0], 2)
                    self.assertEqual((tmp / "real_cffi.bin.aetherpart").read_bytes(), payload_full)


if __name__ == "__main__":
    unittest.main()
