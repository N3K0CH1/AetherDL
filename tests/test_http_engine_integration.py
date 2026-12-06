"""End-to-end HTTP engine integration tests using real local HTTP servers (no mocked httpx)."""

from __future__ import annotations

import hashlib
import http.cookiejar
import http.server
import os
import re
import sys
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

            # Plain http:// URL must NOT receive Secure-flagged cookies!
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
            self.assertEqual(captured["jar_set"], [])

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


if __name__ == "__main__":
    unittest.main()
