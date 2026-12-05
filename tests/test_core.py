"""Unit and integration tests for AetherDL core modules."""

from __future__ import annotations

import base64
import hashlib
import http.server
import os
import socketserver
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path

from aether_dl import APP_VERSION, DEVELOPER, TAGLINE
from aether_dl.bridge import Bridge
from aether_dl.database import Database
from aether_dl.downloader import DownloadManager, extract_archive
from aether_dl.link_analyzer import (
    analyze_url,
    expand_url_pattern,
    extract_urls,
    get_engine_status,
    normalize_share_url,
    estimate_media_sizes,
)
from aether_dl.models import AppSettings, DownloadItem
from aether_dl.updater import (
    check_package_updates,
    get_installed_versions,
    is_newer_version,
    parse_version_tuple,
    update_packages,
)


class _RangeHTTPHandler(http.server.BaseHTTPRequestHandler):
    payload: bytes = b""
    html_page: bytes = b""

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_HEAD(self) -> None:  # noqa: N802
        if self.path == "/payload.bin":
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(self.payload)))
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Disposition", 'attachment; filename="test_payload.bin"')
            self.end_headers()
        elif self.path == "/releases.html":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(self.html_page)))
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/releases.html":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(self.html_page)))
            self.end_headers()
            self.wfile.write(self.html_page)
            return

        if self.path != "/payload.bin":
            self.send_response(404)
            self.end_headers()
            return

        total = len(self.payload)
        range_hdr = self.headers.get("Range")
        if range_hdr and range_hdr.startswith("bytes="):
            spec = range_hdr.replace("bytes=", "").strip()
            start_str, end_str = spec.split("-", 1)
            start = int(start_str) if start_str else 0
            end = int(end_str) if end_str else total - 1
            end = min(end, total - 1)
            chunk = self.payload[start : end + 1]
            self.send_response(206)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
            self.send_header("Content-Length", str(len(chunk)))
            self.end_headers()
            # Throttle slightly so pause/resume tests can catch active chunks cleanly
            pos = 0
            while pos < len(chunk):
                self.wfile.write(chunk[pos : pos + 65536])
                pos += 65536
                time.sleep(0.005)
        else:
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Length", str(total))
            self.end_headers()
            self.wfile.write(self.payload)


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


class AetherCoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.payload = os.urandom(3 * 1024 * 1024)  # 3 MiB random binary
        cls.payload_sha = hashlib.sha256(cls.payload).hexdigest()

        class Handler(_RangeHTTPHandler):
            payload = cls.payload
            html_page = (
                b"<html><head><title>Awesome Release v2.0</title></head>"
                b"<body><a href='/payload.bin'>Download Binary</a>"
                b"<a href='https://example.org/app-linux.AppImage'>AppImage</a>"
                b"<a href='https://example.org/notes'>Read Docs</a></body></html>"
            )

        cls.server = _ThreadedHTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def test_developer_and_version_constants(self) -> None:
        self.assertEqual(DEVELOPER, "N3K0CH1")
        self.assertEqual(APP_VERSION, "1.0.0")
        self.assertEqual(TAGLINE, "Universal Download Manager")
        self.assertNotIn("Liquid-Glass", TAGLINE)

    def test_cloud_share_resolvers_and_pattern_expansion(self) -> None:
        self.assertEqual(
            normalize_share_url("https://github.com/N3K0CH1/repo/blob/main/dist/app.zip"),
            "https://raw.githubusercontent.com/N3K0CH1/repo/main/dist/app.zip",
        )
        self.assertEqual(
            normalize_share_url("https://drive.google.com/file/d/1AbCdEfGhIjK/view?usp=sharing"),
            "https://drive.usercontent.google.com/download?id=1AbCdEfGhIjK&export=download&confirm=t",
        )
        self.assertIn(
            "dl=1",
            normalize_share_url("https://www.dropbox.com/s/xyz123/archive.7z?dl=0"),
        )
        self.assertEqual(
            normalize_share_url("https://pixeldrain.com/u/QwErTy99"),
            "https://pixeldrain.com/api/file/QwErTy99?download",
        )
        self.assertIn(
            "download=1",
            normalize_share_url("https://onedrive.live.com/embed?cid=123&resid=456"),
        )

        # Numeric bracket pattern expansion
        expanded = expand_url_pattern("https://cdn.example.com/part[01-03].rar")
        self.assertEqual(
            expanded,
            [
                "https://cdn.example.com/part01.rar",
                "https://cdn.example.com/part02.rar",
                "https://cdn.example.com/part03.rar",
            ],
        )

        # De-obfuscation (hxxps + Base64 + data URI + range expansion)
        b64_url = base64.b64encode(b"https://mirror.example.org/secret.iso").decode("ascii")
        mixed_text = (
            f"Obfuscated: hxxps://files.example.net/img[1-2].png "
            f"Encoded: {b64_url} "
            f"Inline: data:text/plain;base64,SGVsbG8gQWV0aGVyREw="
        )
        urls = extract_urls(mixed_text)
        self.assertIn("https://files.example.net/img1.png", urls)
        self.assertIn("https://files.example.net/img2.png", urls)
        self.assertIn("https://mirror.example.org/secret.iso", urls)
        self.assertIn("data:text/plain;base64,SGVsbG8gQWV0aGVyREw=", urls)

    def test_quality_changes_update_size(self) -> None:
        info = {
            "duration": 100,
            "formats": [
                {"vcodec": "none", "acodec": "opus", "abr": 128, "filesize": 1_000_000},
                {"vcodec": "avc1", "acodec": "none", "height": 720, "filesize": 20_000_000},
                {"vcodec": "avc1", "acodec": "none", "height": 1080, "filesize": 50_000_000},
                {"vcodec": "avc1", "acodec": "none", "height": 2160, "tbr": 16000},
            ],
        }
        sizes, _est = estimate_media_sizes(info, 100)
        self.assertEqual(sizes["720p"], 21_000_000)
        self.assertEqual(sizes["1080p"], 51_000_000)
        self.assertEqual(sizes["2160p"], 200_000_000 + 1_000_000)
        self.assertEqual(sizes["audio_mp3"], 4_000_000)
        self.assertGreater(sizes["2160p"], sizes["1080p"])

        from aether_dl.link_analyzer import MEDIA_QUALITY_FORMATS, _apply_size_estimates
        from aether_dl.models import GrabbedItem

        low = {"duration": 60, "formats": [{"vcodec": "vp9", "acodec": "none", "height": 360, "filesize": 5_000_000}]}
        lg = GrabbedItem(url="u", filename="a.mp4", engine="ytdlp", formats=list(MEDIA_QUALITY_FORMATS), selected_format="1080p")
        _apply_size_estimates(lg, low, "1080p")
        avail = {f["id"]: f["available"] for f in lg.formats}
        self.assertEqual(avail, {"best": True, "2160p": False, "1080p": False, "720p": False, "audio_mp3": True, "audio_flac": True})
        self.assertEqual(lg.selected_format, "best")

        class _W:
            def eval_js(self, _j): return False
            def send_notification(self, *_a): return None
            def set_theme_bg(self, _t): return False

        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "q.db")
            st = AppSettings(download_dir=tmp, notifications=False)
            mgr = DownloadManager(db, st)
            try:
                br = Bridge(_W(), db, mgr, st)  # type: ignore[arg-type]
                g = GrabbedItem(url="https://y/x", filename="v.mp4", engine="ytdlp", size_bytes=sizes["1080p"], size_by_format=sizes)
                br._apply_grabbed_format(g, "720p")
                self.assertEqual(g.size_bytes, 21_000_000)
                br._apply_grabbed_format(g, "audio_mp3")
                self.assertEqual(g.size_bytes, 4_000_000)
            finally:
                mgr.shutdown()
                db.close()

    def test_cookies_txt_and_flatpak_profile_detection(self) -> None:
        from aether_dl import cookies as ck

        with tempfile.TemporaryDirectory() as tmp:
            os.environ["XDG_CACHE_HOME"] = tmp
            good = Path(tmp) / "cookies.txt"
            good.write_text(
                "# Netscape HTTP Cookie File\n"
                ".youtube.com\tTRUE\t/\tTRUE\t2000000000\tSID\tabc\n"
                "#HttpOnly_.youtube.com\tTRUE\t/\tTRUE\t2000000000\tHSID\tdef\n",
                encoding="utf-8",
            )
            res = ck.prepare("file", str(good), force=True)
            self.assertTrue(res.ok)
            self.assertEqual(res.count, 2)
            self.assertNotEqual(res.path, str(good))  # private copy, original untouched
            self.assertEqual(ck.ydl_cookie_opts("file", str(good)), {"cookiefile": res.path})

            empty = Path(tmp) / "empty.txt"
            empty.write_text("# nothing\n", encoding="utf-8")
            self.assertFalse(ck.prepare("file", str(empty), force=True).ok)
            self.assertFalse(ck.prepare("file", str(Path(tmp) / "missing.txt"), force=True).ok)
            self.assertEqual(ck.ydl_cookie_opts("file", str(empty)), {})
            self.assertEqual(ck.ydl_cookie_opts("none"), {})

            # Flatpak profile root is detected via its cookie database
            fake = Path(tmp) / "flat" / "Default"
            fake.mkdir(parents=True)
            (fake / "Cookies").write_bytes(b"x")
            orig = ck.BROWSERS["chrome"]
            ck.BROWSERS["chrome"] = (orig[0], orig[1], [Path(tmp) / "flat"])
            try:
                self.assertEqual(ck.detect_profiles("chrome"), [Path(tmp) / "flat"])
            finally:
                ck.BROWSERS["chrome"] = orig
            os.environ.pop("XDG_CACHE_HOME", None)

    def test_data_uri_download_sha256_and_priority(self) -> None:
        raw_bytes = b"AetherDL Universal Data URI Payload!"
        b64_data = base64.b64encode(raw_bytes).decode("ascii")
        data_uri = f"data:application/octet-stream;base64,{b64_data}"

        probed = analyze_url(data_uri)
        self.assertEqual(len(probed), 1)
        self.assertEqual(probed[0].engine, "data")
        self.assertEqual(probed[0].size_bytes, len(raw_bytes))

        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "prio.db")
            settings = AppSettings(download_dir=tmp, notifications=False, auto_extract=False)
            mgr = DownloadManager(db, settings)
            try:
                low = DownloadItem(
                    url=data_uri,
                    filename="first.bin",
                    save_dir=tmp,
                    engine="data",
                    status="paused",
                )
                high = DownloadItem(
                    url=data_uri,
                    filename="second.bin",
                    save_dir=tmp,
                    engine="data",
                    status="paused",
                )
                mgr.enqueue_items([low, high])
                mgr.move_to_top(low.id)
                ordered_ids = [d["id"] for d in mgr.get_snapshot()["downloads"]]
                self.assertEqual(ordered_ids[0], low.id)

                mgr.resume(low.id)
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    st = next(d for d in mgr.get_snapshot()["downloads"] if d["id"] == low.id)
                    if st["status"] == "completed":
                        break
                    time.sleep(0.03)

                out_file = Path(tmp) / "first.bin"
                self.assertEqual(out_file.read_bytes(), raw_bytes)
                computed = mgr.compute_sha256(low.id)
                self.assertEqual(computed, hashlib.sha256(raw_bytes).hexdigest())
            finally:
                mgr.shutdown()
                db.close()

    def test_database_persistence_and_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "test.db"
            db = Database(db_path)
            settings = AppSettings(
                download_dir=tmp,
                theme="light",
                chunks_per_download=6,
                auto_start_direct=True,
            )
            db.save_settings(settings)

            item = DownloadItem(
                url="https://example.com/file.zip",
                filename="file.zip",
                save_dir=tmp,
                status="downloading",
            )
            db.upsert_download(item)
            db.close()

            # Re-open DB: previously downloading item must recover as 'paused'
            db2 = Database(db_path)
            loaded_settings = db2.load_settings()
            self.assertEqual(loaded_settings.theme, "light")
            self.assertEqual(loaded_settings.chunks_per_download, 6)
            self.assertTrue(loaded_settings.auto_start_direct)
            items = db2.get_all_downloads()
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0].status, "paused")
            db2.close()

    def test_extract_urls_and_link_analyzer(self) -> None:
        raw = (
            "Check out https://example.com/a.zip, and also "
            '<a href="http://example.org/video.mp4">vid</a> '
            "dup: https://example.com/a.zip"
        )
        urls = extract_urls(raw)
        self.assertEqual(urls, ["https://example.com/a.zip", "http://example.org/video.mp4"])

        # Direct HTTP probe against local test server
        direct = analyze_url(f"http://127.0.0.1:{self.port}/payload.bin")
        self.assertEqual(len(direct), 1)
        self.assertEqual(direct[0].filename, "test_payload.bin")
        self.assertEqual(direct[0].size_bytes, len(self.payload))
        self.assertTrue(direct[0].supports_range)

        # Deep HTML page scrape against local test server
        scraped = analyze_url(f"http://127.0.0.1:{self.port}/releases.html", deep_page_scan=True)
        scraped_urls = [g.url for g in scraped]
        self.assertIn("https://example.org/app-linux.AppImage", scraped_urls)
        self.assertNotIn("https://example.org/notes", scraped_urls)

    def test_engine_status(self) -> None:
        engines = get_engine_status()
        names = {e["name"]: e["available"] for e in engines}
        self.assertTrue(names.get("Multi-Chunk HTTP/HTTPS + Cloud Resolver"))
        self.assertTrue(names.get("yt-dlp Universal Media Extractor"))
        self.assertTrue(names.get("FFmpeg Muxer & Transcoder"))

    def test_multi_chunk_download_and_pause_resume(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "dl.db")
            settings = AppSettings(
                download_dir=tmp,
                max_concurrent=2,
                chunks_per_download=4,
                speed_limit_kbps=1500,  # ~1.5 MB/s so we can reliably pause mid-transfer
                auto_extract=False,
                notifications=False,
            )
            mgr = DownloadManager(db, settings)
            try:
                item = DownloadItem(
                    url=f"http://127.0.0.1:{self.port}/payload.bin",
                    filename="multi.bin",
                    save_dir=tmp,
                    total_bytes=len(self.payload),
                    supports_range=True,
                )
                mgr.enqueue_items([item])

                # Wait until active transfer makes progress, then pause mid-transfer
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    snap = mgr.get_snapshot()["downloads"][0]
                    if snap["downloaded_bytes"] > 128_000:
                        break
                    time.sleep(0.03)

                mgr.pause(item.id)
                time.sleep(0.3)
                paused_snap = mgr.get_snapshot()["downloads"][0]
                self.assertEqual(paused_snap["status"], "paused")
                self.assertLess(paused_snap["downloaded_bytes"], len(self.payload))

                # Uncap speed and resume to completion
                settings.speed_limit_kbps = 0
                mgr.update_settings(settings)
                mgr.resume(item.id)
                deadline = time.monotonic() + 15.0
                final_snap = None
                while time.monotonic() < deadline:
                    snap = mgr.get_snapshot()["downloads"][0]
                    if snap["status"] == "completed":
                        final_snap = snap
                        break
                    self.assertNotEqual(snap["status"], "failed", f"Download failed: {snap['error']}")
                    time.sleep(0.05)

                self.assertIsNotNone(final_snap, "Download did not complete in time")
                out_file = Path(tmp) / final_snap["filename"]
                self.assertTrue(out_file.exists())
                actual_sha = hashlib.sha256(out_file.read_bytes()).hexdigest()
                self.assertEqual(actual_sha, self.payload_sha)
            finally:
                mgr.shutdown()
                db.close()

    def test_archive_auto_extract(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            zip_path = Path(tmp) / "bundle.zip"
            with zipfile.ZipFile(zip_path, "w") as zf:
                zf.writestr("hello.txt", "Liquid Glass!")
            dest = extract_archive(zip_path)
            self.assertIsNotNone(dest)
            self.assertEqual((dest / "hello.txt").read_text(encoding="utf-8"), "Liquid Glass!")

    def test_bridge_instant_download_and_redownload(self) -> None:
        class _DummyWindow:
            def eval_js(self, _js: str) -> bool:
                return False

            def send_notification(self, _t: str, _b: str) -> None:
                return

            def set_theme_bg(self, _theme: str) -> bool:
                return False

        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "bridge.db")
            settings = AppSettings(download_dir=tmp, notifications=False, auto_extract=False)
            mgr = DownloadManager(db, settings)
            bridge = Bridge(_DummyWindow(), db, mgr, settings)  # type: ignore[arg-type]
            try:
                init_data = bridge._execute_action("init", {})
                self.assertEqual(init_data["app"]["version"], "1.0.0")
                self.assertEqual(init_data["app"]["developer"], "N3K0CH1")
                self.assertGreater(init_data["disk_free_bytes"], 0)

                count = bridge.grab_links_from_text(
                    f"http://127.0.0.1:{self.port}/payload.bin",
                    source="instant",
                    instant=True,
                )
                self.assertEqual(count, 1)

                deadline = time.monotonic() + 10.0
                done_id = None
                while time.monotonic() < deadline:
                    dls = mgr.get_snapshot()["downloads"]
                    if dls and dls[0]["status"] == "completed":
                        done_id = dls[0]["id"]
                        break
                    time.sleep(0.05)
                self.assertIsNotNone(done_id)

                res = bridge._execute_action("download_redownload", {"id": done_id})
                self.assertIn("id", res)
                self.assertNotEqual(res["id"], done_id)
                self.assertEqual(len(mgr.get_snapshot()["downloads"]), 2)
            finally:
                mgr.shutdown()
                db.close()

    def test_updater_version_comparison_and_mocked_check(self) -> None:
        self.assertEqual(parse_version_tuple("2026.11.23"), (2026, 11, 23))
        self.assertTrue(is_newer_version("2026.12.04", "2026.11.23"))
        self.assertTrue(is_newer_version("0.28.1", "0.28.0"))
        self.assertFalse(is_newer_version("2026.11.23", "2026.11.23"))
        self.assertFalse(is_newer_version("2026.10.01", "2026.11.23"))

        installed = get_installed_versions()
        self.assertIn("yt-dlp", installed)
        self.assertIsNotNone(installed["yt-dlp"])

        def fake_fetch(name: str) -> str:
            if name == "yt-dlp":
                return "9999.01.01"
            return installed.get(name) or "1.0.0"

        res = check_package_updates(fetch_fn=fake_fetch)
        self.assertEqual(res["updates_available"], 1)
        yt_row = next(p for p in res["packages"] if p["name"] == "yt-dlp")
        self.assertTrue(yt_row["update_available"])
        self.assertEqual(yt_row["latest_version"], "9999.01.01")
        self.assertEqual(yt_row["status"], "update_available")

        with self.assertRaises(ValueError):
            update_packages(["not-a-managed-pkg"])


if __name__ == "__main__":
    unittest.main()
