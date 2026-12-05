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
        self.assertEqual(APP_VERSION, "1.1.4")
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
        self.assertEqual(
            avail,
            {"best": True, "2160p": False, "1080p": False, "720p": False, "360p": True, "audio_mp3": True, "audio_flac": True},
        )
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
            opts = ck.ydl_cookie_opts("file", str(good))
            self.assertIn("cookiefile", opts)
            self.assertNotEqual(opts["cookiefile"], str(good))
            self.assertEqual(Path(opts["cookiefile"]).read_text(encoding="utf-8"), Path(res.path).read_text(encoding="utf-8"))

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

    def test_container_codec_bitrate_and_live_catalog(self) -> None:
        from aether_dl.link_analyzer import (
            MEDIA_QUALITY_FORMATS,
            _apply_size_estimates,
            is_media_host,
            resolve_grabbed_media_selection,
        )
        from aether_dl.models import GrabbedItem
        from aether_dl.platform_utils import detect_js_runtimes

        self.assertIn("deno", detect_js_runtimes())
        self.assertTrue(is_media_host("https://www.youtube.com/watch?v=dQw4w9WgXcQ"))
        self.assertFalse(is_media_host("https://www.mediafire.com/file/abc/test.zip/file"))

        info = {
            "duration": 120,
            "formats": [
                {"format_id": "140", "ext": "m4a", "vcodec": "none", "acodec": "mp4a.40.2", "abr": 128, "filesize": 2_000_000, "protocol": "https"},
                {"format_id": "251", "ext": "webm", "vcodec": "none", "acodec": "opus", "abr": 160, "filesize": 2_400_000, "protocol": "https"},
                {"format_id": "134", "ext": "mp4", "vcodec": "avc1.4D401E", "acodec": "none", "height": 360, "fps": 30, "vbr": 558, "filesize": 8_000_000, "protocol": "https"},
                {"format_id": "243", "ext": "webm", "vcodec": "vp9", "acodec": "none", "height": 360, "fps": 30, "vbr": 368, "filesize": 5_500_000, "protocol": "https"},
                {"format_id": "299", "ext": "mp4", "vcodec": "avc1.64002A", "acodec": "none", "height": 1080, "fps": 60, "vbr": 4252, "filesize": 64_000_000, "protocol": "https"},
                {"format_id": "399", "ext": "mp4", "vcodec": "av01.0.09M.08", "acodec": "none", "height": 1080, "fps": 60, "vbr": 3610, "filesize": 54_000_000, "protocol": "https"},
                # Bloated HLS variant that must be ignored because direct HTTPS formats exist
                {"format_id": "605", "ext": "mp4", "vcodec": "vp09.00.21.08", "acodec": "none", "height": 360, "fps": 30, "vbr": 900, "filesize_approx": 15_000_000, "protocol": "m3u8_native", "format_note": "Untested"},
            ],
        }
        g = GrabbedItem(url="https://youtube.com/watch?v=test", filename="vid.mp4", engine="ytdlp", duration=120, formats=list(MEDIA_QUALITY_FORMATS))
        _apply_size_estimates(g, info, "best")

        # Switching to WebM: only 360p exists, higher tiers disabled, codec is strictly VP9
        g.selected_container = "webm"
        resolve_grabbed_media_selection(g)
        avail = {f["id"]: f["available"] for f in g.formats}
        self.assertTrue(avail["360p"])
        self.assertFalse(avail["1080p"])
        self.assertFalse(avail["2160p"])
        self.assertEqual([c["id"] for c in g.available_codecs], ["vp9"])
        self.assertEqual(g.selected_codec, "vp9")
        self.assertEqual(g.bitrate_kbps, 368 + 160)
        self.assertEqual(g.size_bytes, 5_500_000 + 2_400_000)
        self.assertFalse(g.size_estimated)
        self.assertEqual(g.resolved_format_spec, "243+251/243+bestaudio/best")
        self.assertTrue(g.filename.endswith(".webm"))

        # Switching to MP4 1080p: shows AV1 and H.264 (not VP9!), reports fps=60 and exact bitrate/size
        g.selected_container = "mp4"
        g.selected_format = "1080p"
        resolve_grabbed_media_selection(g)
        codec_ids = [c["id"] for c in g.available_codecs]
        self.assertEqual(codec_ids, ["auto", "av01", "avc1"])
        self.assertEqual(g.fps, 60)
        self.assertGreater(g.bitrate_kbps, 3000)

        # Livestream item preserves bitrate & clears static size
        live_g = GrabbedItem(
            url="https://youtube.com/watch?v=live",
            filename="stream.ts",
            engine="ytdlp",
            is_live=True,
            formats=list(MEDIA_QUALITY_FORMATS),
        )
        _apply_size_estimates(
            live_g,
            {
                "is_live": True,
                "formats": [
                    {"format_id": "96", "ext": "mp4", "vcodec": "avc1.640028", "acodec": "mp4a.40.2", "height": 1080, "fps": 60, "tbr": 5400, "protocol": "m3u8"}
                ],
            },
            "best",
        )
        self.assertTrue(live_g.is_live)
        self.assertEqual(live_g.size_bytes, 0)
        self.assertEqual(live_g.bitrate_kbps, 5400)

    def test_file_host_html_and_api_parsers(self) -> None:
        from aether_dl.host_resolvers import (
            is_file_host,
            parse_1fichier_html,
            parse_archive_org_metadata,
            parse_filebin_response,
            parse_fuckingfast_html,
            parse_gdrive_confirm_html,
            parse_gofile_response,
            parse_krakenfiles_html,
            parse_mediafire_html,
            resolve_file_host,
        )
        from aether_dl.link_analyzer import _pick_thumbnail

        self.assertTrue(is_file_host("https://www.mediafire.com/file/xyz/archive.zip/file"))
        self.assertTrue(is_file_host("https://gofile.io/d/AbCdEf"))
        self.assertTrue(is_file_host("https://archive.org/details/sample-iso"))
        self.assertTrue(is_file_host("https://krakenfiles.com/view/abc123/file.html"))
        self.assertTrue(is_file_host("https://fuckingfast.co/xyz123"))

        # Thumbnail picker prefers fast JPEG/PNG over WEBP and synthesizes YouTube fallback
        self.assertEqual(
            _pick_thumbnail({
                "thumbnail": "https://i.ytimg.com/vi_webp/abc/maxresdefault.webp",
                "thumbnails": [
                    {"url": "https://i.ytimg.com/vi/abc/hqdefault.jpg", "width": 480},
                    {"url": "https://i.ytimg.com/vi_webp/abc/maxresdefault.webp", "width": 1280},
                ],
            }),
            "https://i.ytimg.com/vi/abc/hqdefault.jpg",
        )
        self.assertEqual(
            _pick_thumbnail({"id": "dQw4w9WgXcQ", "ie_key": "Youtube"}),
            "https://i.ytimg.com/vi/dQw4w9WgXcQ/hqdefault.jpg",
        )

        # Archive.org metadata parser
        ao_items = parse_archive_org_metadata(
            "my-item",
            {
                "metadata": {"title": "My Archive"},
                "files": [
                    {"name": "my-item_meta.xml", "format": "Metadata", "size": "500"},
                    {"name": "firmware.bin", "format": "Binary", "size": "1048576"},
                ],
            },
            "https://archive.org/details/my-item",
        )
        self.assertEqual(len(ao_items), 1)
        self.assertEqual(ao_items[0].filename, "firmware.bin")
        self.assertEqual(ao_items[0].size_bytes, 1048576)

        # Krakenfiles form parser
        act, tok, kname = parse_krakenfiles_html(
            '<title>pack.7z</title><form id="dl-form" action="/download/k123"><input name="token" value="tok99"/></form>',
            "https://krakenfiles.com/view/k123/file.html",
        )
        self.assertEqual(act, "https://krakenfiles.com/download/k123")
        self.assertEqual(tok, "tok99")
        self.assertEqual(kname, "pack.7z")

        # FuckingFast JS extractor
        self.assertEqual(
            parse_fuckingfast_html('<script>window.open("https://fuckingfast.co/dl/tok123")</script>'),
            "https://fuckingfast.co/dl/tok123",
        )

        # 1Fichier cooldown & direct button parser
        d_1f, err_1f = parse_1fichier_html('<a class="ok btn-general" href="https://a.1fichier.com/c123">Download</a>', "https://1fichier.com/?x")
        self.assertEqual(d_1f, "https://a.1fichier.com/c123")
        self.assertIsNone(err_1f)

        # Filebin JSON parser
        fb_items = parse_filebin_response({"files": [{"filename": "notes.pdf", "bytes": 4200, "content-type": "application/pdf"}]}, "bin99")
        self.assertEqual(fb_items[0].resolved_url, "https://filebin.net/bin99/notes.pdf")

        # MEGA honest client-side encryption error
        mega_res = resolve_file_host("https://mega.nz/file/abc#key")
        self.assertIsNotNone(mega_res)
        self.assertEqual(mega_res[0].status, "error")

        scrambled = base64.b64encode(b"https://download123.mediafire.com/tok/archive.7z").decode("ascii")
        mf_html_scrambled = f'<a id="downloadButton" data-scrambled-url="{scrambled}" href="#">Download</a>'
        self.assertEqual(
            parse_mediafire_html(mf_html_scrambled, "https://www.mediafire.com/file/xyz/archive.7z/file"),
            "https://download123.mediafire.com/tok/archive.7z",
        )
        mf_html_href = '<a aria-label="Download file" href="https://download99.mediafire.com/tok/tool.zip">DL</a>'
        self.assertEqual(
            parse_mediafire_html(mf_html_href, "https://www.mediafire.com/file/xyz/tool.zip/file"),
            "https://download99.mediafire.com/tok/tool.zip",
        )

        gd_html = (
            '<form id="download-form" action="https://drive.usercontent.google.com/download" method="get">'
            '<input type="hidden" name="id" value="FILE123">'
            '<input type="hidden" name="export" value="download">'
            '<input type="hidden" name="confirm" value="t">'
            '<input type="hidden" name="uuid" value="abc-def">'
            "</form>"
        )
        gd_url = parse_gdrive_confirm_html(gd_html, "https://drive.usercontent.google.com/download")
        self.assertIn("id=FILE123", gd_url or "")
        self.assertIn("uuid=abc-def", gd_url or "")

        gf_payload = {
            "status": "ok",
            "data": {
                "name": "MyBundle",
                "children": {
                    "f1": {"type": "file", "name": "rom.zip", "size": 123456, "link": "https://store1.gofile.io/download/rom.zip", "mimetype": "application/zip"}
                },
            },
        }
        gf_items = parse_gofile_response(gf_payload, "tok_xyz", "https://gofile.io/d/123")
        self.assertEqual(len(gf_items), 1)
        self.assertEqual(gf_items[0].filename, "rom.zip")
        self.assertEqual(gf_items[0].size_bytes, 123456)
        self.assertEqual(gf_items[0].extra_headers.get("Cookie"), "accountToken=tok_xyz")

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
                glow_intensity="none",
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
            self.assertEqual(loaded_settings.glow_intensity, "none")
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
        self.assertTrue(names.get("Multi-Chunk HTTP/HTTPS + 30+ Host Resolvers"))
        self.assertTrue(names.get("MEGA Native AES-CTR Engine"))
        self.assertIn("BitTorrent Engine (aria2c)", names)
        self.assertTrue(names.get("yt-dlp Universal Media Extractor"))
        self.assertTrue(names.get("JavaScript Runtime (YouTube EJS)"))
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
                self.assertEqual(init_data["app"]["version"], "1.1.4")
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

    def test_mega_crypto_and_url_parser(self) -> None:
        import json
        import struct
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from aether_dl.mega_engine import (
            decrypt_attr,
            make_ctr_decryptor,
            mega_b64decode,
            mega_b64encode,
            parse_mega_time_left,
            parse_mega_url,
            split_file_key,
        )

        # Build a realistic 32-byte scrambled MEGA key
        aes_key = bytes(range(16))
        nonce = bytes(range(16, 24))
        meta_mac = b"\xaa\xbb\xcc\xdd\xee\xff\x11\x22"
        aes_words = struct.unpack(">4I", aes_key)
        nonce_words = struct.unpack(">2I", nonce)
        mac_words = struct.unpack(">2I", meta_mac)
        raw_key = struct.pack(
            ">8I",
            aes_words[0] ^ nonce_words[0],
            aes_words[1] ^ nonce_words[1],
            aes_words[2] ^ mac_words[0],
            aes_words[3] ^ mac_words[1],
            nonce_words[0],
            nonce_words[1],
            mac_words[0],
            mac_words[1],
        )
        key_b64 = mega_b64encode(raw_key)
        self.assertEqual(mega_b64decode(key_b64), raw_key)

        parsed_file = parse_mega_url(f"https://mega.nz/file/AbC12345#{key_b64}")
        self.assertIsNotNone(parsed_file)
        self.assertEqual(parsed_file["kind"], "file")
        self.assertEqual(parsed_file["id"], "AbC12345")
        self.assertEqual(parsed_file["key"], key_b64)

        parsed_folder = parse_mega_url("https://mega.nz/folder/Folder1#FoldKey9/file/NodeX")
        self.assertIsNotNone(parsed_folder)
        self.assertEqual(parsed_folder["kind"], "folder")
        self.assertEqual(parsed_folder["node_id"], "NodeX")

        parsed_legacy = parse_mega_url(f"https://mega.co.nz/#!LegId!{key_b64}")
        self.assertIsNotNone(parsed_legacy)
        self.assertEqual(parsed_legacy["kind"], "file")
        self.assertEqual(parsed_legacy["id"], "LegId")

        dk, n64 = split_file_key(raw_key)
        self.assertEqual(dk, aes_key)
        self.assertEqual(n64, nonce)

        # Encrypt MEGA attribute payload & verify decrypt_attr
        attr_plain = b"MEGA" + json.dumps({"n": "Linux-Distro.iso"}).encode("utf-8")
        attr_plain += b"\x00" * ((16 - len(attr_plain) % 16) % 16)
        enc = Cipher(algorithms.AES(aes_key), modes.CBC(b"\x00" * 16)).encryptor()
        enc_attr = enc.update(attr_plain) + enc.finalize()
        self.assertEqual(decrypt_attr(mega_b64encode(enc_attr), aes_key)["n"], "Linux-Distro.iso")

        # Encrypt 256 bytes using offset=0 CTR and verify resume decryption at offset 0 AND unaligned offset 103
        plain_data = os.urandom(256)
        enc_ctr, _ = make_ctr_decryptor(aes_key, n64, offset=0)
        cipher_data = enc_ctr.update(plain_data)
        dec0, _ = make_ctr_decryptor(aes_key, n64, offset=0)
        self.assertEqual(dec0.update(cipher_data), plain_data)
        dec103, skip103 = make_ctr_decryptor(aes_key, n64, offset=103)
        self.assertEqual(skip103, 103 % 16)
        self.assertEqual(dec103.update(cipher_data[103:]), plain_data[103:])

        self.assertEqual(parse_mega_time_left({"x-mega-time-left": "1842"}), 1842)
        self.assertEqual(parse_mega_time_left({"retry-after": "95"}), 95)

    def test_quota_tracker_ledger_and_cooldowns(self) -> None:
        from aether_dl.quotas import QuotaTracker, host_key_from_url

        self.assertEqual(host_key_from_url("https://mega.nz/file/abc#xyz"), "mega")
        self.assertEqual(host_key_from_url("https://pixeldrain.com/u/abc"), "pixeldrain")
        self.assertEqual(host_key_from_url("https://1fichier.com/?xyz"), "1fichier")
        self.assertEqual(host_key_from_url("https://drive.google.com/file/d/123/view"), "gdrive")

        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "quotas.db")
            try:
                qt = QuotaTracker(db)
                qt.record_transfer("mega", 1048576)
                qt.record_transfer("mega", 524288)
                snap = qt.get_snapshot()
                mega_row = next(h for h in snap["hosts"] if h["host"] == "mega")
                self.assertEqual(mega_row["used_bytes"], 1572864)
                self.assertEqual(mega_row["remaining_seconds"], 0)

                qt.set_cooldown("mega", 900, "Bandwidth limit reached", exact=True)
                snap2 = qt.get_snapshot()
                mega_row2 = next(h for h in snap2["hosts"] if h["host"] == "mega")
                self.assertGreater(mega_row2["remaining_seconds"], 800)
                self.assertGreater(snap2["next_reset_seconds"], 800)

                qt.clear_cooldown("mega")
                snap3 = qt.get_snapshot()
                mega_row3 = next(h for h in snap3["hosts"] if h["host"] == "mega")
                self.assertEqual(mega_row3["remaining_seconds"], 0)
            finally:
                db.close()

    def test_torrent_bencode_magnet_and_extract_urls(self) -> None:
        from aether_dl.torrent_engine import bdecode, parse_magnet_url, parse_torrent_bytes

        # Synthetic .torrent bencode blob
        def _benc(obj: object) -> bytes:
            if isinstance(obj, int):
                return f"i{obj}e".encode("ascii")
            if isinstance(obj, bytes):
                return f"{len(obj)}:".encode("ascii") + obj
            if isinstance(obj, str):
                b = obj.encode("utf-8")
                return f"{len(b)}:".encode("ascii") + b
            if isinstance(obj, list):
                return b"l" + b"".join(_benc(x) for x in obj) + b"e"
            if isinstance(obj, dict):
                items = sorted((k.encode("utf-8") if isinstance(k, str) else k, v) for k, v in obj.items())
                return b"d" + b"".join(_benc(k) + _benc(v) for k, v in items) + b"e"
            raise TypeError(type(obj))

        raw_torrent = _benc(
            {
                "announce": "https://tracker.example.org/announce",
                "info": {
                    "name": "debian-12.iso",
                    "piece length": 262144,
                    "pieces": b"\x00" * 20,
                    "length": 671088640,
                },
            }
        )
        decoded = bdecode(raw_torrent)
        self.assertEqual(decoded[b"announce"], b"https://tracker.example.org/announce")
        meta = parse_torrent_bytes(raw_torrent)
        self.assertEqual(meta["name"], "debian-12.iso")
        self.assertEqual(meta["total_size"], 671088640)
        self.assertEqual(len(meta["info_hash"]), 40)

        mag = parse_magnet_url(
            "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=Fedora+Workstation&xl=2147483648"
        )
        self.assertEqual(mag["name"], "Fedora Workstation")
        self.assertEqual(mag["size"], 2147483648)
        self.assertEqual(mag["info_hash"], "0123456789abcdef0123456789abcdef01234567")

        extracted = extract_urls(
            "Download magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=Test and https://example.com/a.zip"
        )
        self.assertEqual(len(extracted), 2)
        self.assertTrue(extracted[0].startswith("magnet:?"))

    def test_debrid_and_expanded_filehost_parsers(self) -> None:
        from aether_dl.debrid import is_debrid_only_host
        from aether_dl.host_resolvers import (
            parse_modrinth_versions,
            parse_nextcloud_html,
            parse_pcloud_json,
            parse_qiwigg_html,
            parse_swisstransfer_json,
            parse_yandex_disk_resource,
            resolve_file_host,
        )

        self.assertTrue(is_debrid_only_host("https://rapidgator.net/file/12345/archive.rar"))
        self.assertFalse(is_debrid_only_host("https://mediafire.com/file/12345/archive.rar"))
        rg_res = resolve_file_host("https://rapidgator.net/file/12345/archive.rar")
        self.assertIsNotNone(rg_res)
        self.assertEqual(rg_res[0].status, "error")
        self.assertTrue(rg_res[0].can_open_browser)

        yd = parse_yandex_disk_resource(
            {"type": "file", "name": "notes.pdf", "size": 4096, "mime_type": "application/pdf"},
            "https://downloader.disk.yandex.ru/disk/notes.pdf",
            "https://disk.yandex.com/i/abc",
        )
        self.assertEqual(yd[0].filename, "notes.pdf")
        self.assertEqual(yd[0].size_bytes, 4096)

        pc = parse_pcloud_json(
            {"result": 0, "hosts": ["p-fra1.pcloud.com"], "path": "/cBZ/rom.zip"},
            "https://u.pcloud.link/publink/show?code=XYZ",
        )
        self.assertEqual(pc[0].resolved_url, "https://p-fra1.pcloud.com/cBZ/rom.zip")

        st = parse_swisstransfer_json(
            {
                "data": {
                    "downloadHost": "dl.swisstransfer.com",
                    "container": {
                        "message": "Assets",
                        "files": [{"UUID": "file-1", "fileName": "pack.7z", "fileSizeInBytes": 123456}],
                    },
                }
            },
            "uuid-999",
            "https://www.swisstransfer.com/d/uuid-999",
        )
        self.assertEqual(st[0].resolved_url, "https://dl.swisstransfer.com/api/download/uuid-999/file-1")

        mr = parse_modrinth_versions(
            [{"files": [{"primary": True, "url": "https://cdn.modrinth.com/data/x/mod.jar", "filename": "mod.jar", "size": 55000}]}],
            "sodium",
            "https://modrinth.com/mod/sodium",
        )
        self.assertEqual(mr[0].filename, "mod.jar")

        q_url, q_name = parse_qiwigg_html(
            '<h1>bundle.zip</h1><a id="DownloadButton" href="https://spyderrock.com/abc.zip">DL</a>',
            "https://qiwi.gg/file/abc",
        )
        self.assertEqual(q_url, "https://spyderrock.com/abc.zip")
        self.assertEqual(q_name, "bundle.zip")

        self.assertEqual(
            parse_nextcloud_html('<div id="nextcloud"></div>', "https://cloud.example.org/s/Tok123456"),
            "https://cloud.example.org/s/Tok123456/download",
        )

    def test_v112_buzzheavier_workupload_quotas_throughput_and_torrent_settings(self) -> None:
        from aether_dl.host_resolvers import parse_buzzheavier_hx_get
        from aether_dl.net_utils import detect_captcha_or_challenge
        from aether_dl.quotas import QUOTA_HOSTS, QuotaTracker, host_key_from_url
        from aether_dl.updater import MANAGED_PACKAGE_NAMES

        # 1. Buzzheavier signed hx-get extraction & Workupload human-verification gate detection
        hx_path, title_name = parse_buzzheavier_hx_get(
            "<title>[Demo] Archive_v2.rar</title>"
            '<a hx-get="/o8o4gv15b8qd/download?t=MTc5Nj.sig123&amp;alt=true">Download</a>'
        )
        self.assertEqual(hx_path, "/o8o4gv15b8qd/download?t=MTc5Nj.sig123&alt=true")
        self.assertEqual(title_name, "[Demo] Archive_v2.rar")
        gate_msg = detect_captcha_or_challenge("<html><head><title>workupload - Are you a human?</title></head></html>")
        self.assertIsNotNone(gate_msg)
        self.assertIn("human", gate_msg.lower())

        # 2. Expanded QUOTA_HOSTS, sorting cooldowns first, and reset_usage
        self.assertIn("buzzheavier", QUOTA_HOSTS)
        self.assertIn("workupload", QUOTA_HOSTS)
        self.assertIn("dropbox", QUOTA_HOSTS)
        self.assertIn("yandex", QUOTA_HOSTS)
        self.assertEqual(host_key_from_url("https://buzzheavier.com/o8o4gv15b8qd"), "buzzheavier")

        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "v112.db")
            try:
                qt = QuotaTracker(db)
                qt.record_transfer("buzzheavier", 2048)
                qt.set_cooldown("workupload", 600, "Are you a human? gate", exact=True)
                snap = qt.get_snapshot()
                self.assertEqual(snap["hosts"][0]["host"], "workupload")
                self.assertGreater(snap["hosts"][0]["remaining_seconds"], 500)
                qt.reset_usage("buzzheavier")
                buzz_row = next(h for h in qt.get_snapshot()["hosts"] if h["host"] == "buzzheavier")
                self.assertEqual(buzz_row["used_bytes"], 0)

                # 3. Throughput _record_zero_if_idle drains non-zero tail cleanly when idle
                cfg = AppSettings(
                    download_dir=tmp,
                    notifications=False,
                    torrent_seed_time_mins=45,
                    torrent_max_peers=90,
                    torrent_listen_port=51413,
                    torrent_enable_dht=False,
                    torrent_require_encryption=True,
                    torrent_sequential=True,
                )
                db.save_settings(cfg)
                loaded_cfg = db.load_settings()
                self.assertEqual(loaded_cfg.torrent_seed_time_mins, 45)
                self.assertEqual(loaded_cfg.torrent_max_peers, 90)
                self.assertEqual(loaded_cfg.torrent_listen_port, 51413)
                self.assertFalse(loaded_cfg.torrent_enable_dht)
                self.assertTrue(loaded_cfg.torrent_require_encryption)
                self.assertTrue(loaded_cfg.torrent_sequential)

                mgr = DownloadManager(db, loaded_cfg)
                try:
                    mgr._speed_history.append(10_500_000.0)
                    mgr._record_zero_if_idle()
                    self.assertEqual(mgr._speed_history[-1], 0.0)
                finally:
                    mgr.shutdown()
            finally:
                db.close()

        # 4. Updater includes certifi and httpcore
        self.assertIn("certifi", MANAGED_PACKAGE_NAMES)
        self.assertIn("httpcore", MANAGED_PACKAGE_NAMES)

    def test_v113_web_capture_handoff_and_webkit_lifecycle(self) -> None:
        from aether_dl.web_capture import should_handoff_to_http

        # Routing decisions: binary + range/size -> HTTP 16-chunk handoff; 403/HTML -> WebKit stream fallback
        self.assertTrue(should_handoff_to_http({"status_code": 200, "is_html": False, "supports_range": True, "content_length": 1024}))
        self.assertTrue(should_handoff_to_http({"status_code": 206, "is_html": False, "supports_range": False, "content_length": 50000}))
        self.assertFalse(should_handoff_to_http({"status_code": 403, "is_html": False, "supports_range": True, "content_length": 1024}))
        self.assertFalse(should_handoff_to_http({"status_code": 200, "is_html": True, "supports_range": True, "content_length": 1024}))
        self.assertFalse(should_handoff_to_http(None))

        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "capture.db")
            try:
                cfg = AppSettings(download_dir=tmp, notifications=False, auto_extract=False, auto_open_capture=False)
                db.save_settings(cfg)
                self.assertFalse(db.load_settings().auto_open_capture)

                mgr = DownloadManager(db, cfg)
                try:
                    cancelled_ids: list[str] = []
                    wk_item = DownloadItem(
                        url="https://buzzheavier.com/demo123",
                        resolved_url="https://cdn.example/demo.bin",
                        filename="demo.bin",
                        package_name="Buzzheavier",
                        save_dir=tmp,
                        host_key="buzzheavier",
                        total_bytes=12,
                    )
                    mgr.register_webkit_download(wk_item, lambda: cancelled_ids.append(wk_item.id))
                    mgr.update_webkit_progress(wk_item.id, 6, 12, 1024.0)
                    snap = mgr.get_snapshot()
                    row = next(d for d in snap["downloads"] if d["id"] == wk_item.id)
                    self.assertEqual(row["engine"], "webkit")
                    self.assertEqual(row["downloaded_bytes"], 6)

                    part = Path(tmp) / "demo.bin.wk.aetherpart"
                    target = Path(tmp) / "demo.bin"
                    part.write_bytes(b"hello_webkit")
                    mgr.finish_webkit_download(wk_item.id, part, target)
                    self.assertTrue(target.exists())
                    self.assertFalse(part.exists())
                    done_row = next(d for d in mgr.get_snapshot()["downloads"] if d["id"] == wk_item.id)
                    self.assertEqual(done_row["status"], "completed")
                    buzz_q = next(h for h in mgr.quotas.get_snapshot()["hosts"] if h["host"] == "buzzheavier")
                    self.assertEqual(buzz_q["used_bytes"], 12)

                    # Cancel callback invoked on remove()
                    wk2 = DownloadItem(
                        url="https://workupload.com/file/abc",
                        filename="fail_or_cancel.bin",
                        package_name="Workupload",
                        save_dir=tmp,
                    )
                    mgr.register_webkit_download(wk2, lambda: cancelled_ids.append(wk2.id))
                    mgr.remove(wk2.id)
                    self.assertIn(wk2.id, cancelled_ids)
                finally:
                    mgr.shutdown()
            finally:
                db.close()

    def test_v114_cookie_jar_handles_8_columns_and_httponly(self) -> None:
        import warnings
        from aether_dl.cookies import _sanitize_netscape_file, load_cookie_jar

        cookie_text = "\n".join([
            "# Netscape HTTP Cookie File",
            ".example.com\tTRUE\t/\tFALSE\t1893456000\tnormal_ck\tabc123",
            "#HttpOnly_.example.org\tTRUE\t/\tTRUE\t0\tsess_ck\tsecret_val",
            ".tabbed.org\tTRUE\t/\tFALSE\t1893456000\teight_col\tpart1\tpart2",
            "mismatch.org\tTRUE\t/\tFALSE\t1893456000\tmis_ck\tval9",
        ]) + "\n"

        with tempfile.TemporaryDirectory() as tmp:
            ck_path = Path(tmp) / "cookies.txt"
            ck_path.write_text(cookie_text, encoding="utf-8")

            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                jar = load_cookie_jar("file", str(ck_path))
                self.assertEqual(
                    [w for w in caught if issubclass(w.category, UserWarning)],
                    [],
                )

            self.assertIsNotNone(jar)
            assert jar is not None
            cookies = {c.name: c for c in jar}
            self.assertEqual(set(cookies.keys()), {"normal_ck", "sess_ck", "eight_col", "mis_ck"})
            self.assertEqual(cookies["eight_col"].value, "part1 part2")
            self.assertTrue(cookies["sess_ck"].has_nonstandard_attr("HttpOnly"))
            self.assertTrue(cookies["sess_ck"].discard)

            # Verify _sanitize_netscape_file collapses extra tabs for yt-dlp compatibility
            san_path = Path(tmp) / "sanitized.txt"
            san_path.write_text(cookie_text, encoding="utf-8")
            _sanitize_netscape_file(san_path)
            san_line = next(l for l in san_path.read_text(encoding="utf-8").splitlines() if "eight_col" in l)
            self.assertEqual(len(san_line.split("\t")), 7)

    def test_v114_torrent_dht_trackers_b64_and_unpause(self) -> None:
        import threading
        from unittest.mock import MagicMock, patch
        from aether_dl.torrent_engine import Aria2RpcManager, DEFAULT_DHT_ENTRY_POINT

        # 1. Verify aria2c startup args include DHT bootstrap, DHT cache path, trackers & port range
        mgr_rpc = Aria2RpcManager()
        captured_cmd: list[str] = []

        class _FakeProc:
            def poll(self):
                return None

            def wait(self, timeout=None):
                return 0

            def terminate(self):
                pass

        def _fake_popen(cmd, **_kwargs):
            captured_cmd.extend(cmd)
            return _FakeProc()

        with (
            patch("shutil.which", return_value="/usr/bin/aria2c"),
            patch("subprocess.Popen", side_effect=_fake_popen),
            patch.object(mgr_rpc, "_call", return_value={"version": "1.37.0"}),
        ):
            mgr_rpc.ensure_running(listen_port=6881, enable_dht=True)
            mgr_rpc._proc = None

        self.assertIn(f"--dht-entry-point={DEFAULT_DHT_ENTRY_POINT}", captured_cmd)
        self.assertTrue(any(a.startswith("--dht-file-path=") for a in captured_cmd))
        self.assertTrue(any(a.startswith("--bt-tracker=udp://tracker.opentrackr.org") for a in captured_cmd))
        self.assertIn("--bt-save-metadata=true", captured_cmd)
        self.assertIn("--listen-port=6881-6891", captured_cmd)
        self.assertIn("--dht-listen-port=6881-6891", captured_cmd)

        # Verify add_magnet passes public trackers
        with patch.object(mgr_rpc, "_call", return_value="gid_mag_1") as call_mock:
            gid = mgr_rpc.add_magnet("magnet:?xt=urn:btih:1234", "/tmp")
            self.assertEqual(gid, "gid_mag_1")
            args = call_mock.call_args[0]
            self.assertEqual(args[0], "aria2.addUri")
            self.assertIn("bt-tracker", args[1][1])

        # 2. Verify _download_torrent handles torrent-b64:// and unpauses paused GIDs
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "tor.db")
            try:
                cfg = AppSettings(download_dir=tmp, notifications=False, auto_extract=False)
                dm = DownloadManager(db, cfg)
                try:
                    dm.torrent_rpc.ensure_running = MagicMock()
                    dm.torrent_rpc.add_torrent_b64 = MagicMock(return_value="gid_b64")
                    dm.torrent_rpc.add_magnet = MagicMock(return_value="gid_mag")
                    dm.torrent_rpc.unpause = MagicMock()
                    dm.torrent_rpc.remove = MagicMock()
                    dm.torrent_rpc.tell_status = MagicMock(
                        return_value={
                            "status": "complete",
                            "completedLength": "1024",
                            "totalLength": "1024",
                            "downloadSpeed": "0",
                            "uploadSpeed": "0",
                            "uploadLength": "0",
                            "numSeeders": "2",
                            "connections": "3",
                            "bittorrent": {"info": {"name": "ubuntu.iso"}},
                            "files": [{"path": str(Path(tmp) / "ubuntu.iso")}],
                        }
                    )

                    item_b64 = DownloadItem(
                        url="/tmp/ubuntu.torrent",
                        resolved_url="torrent-b64://AQID",
                        filename="ubuntu.torrent",
                        package_name="BitTorrent",
                        save_dir=tmp,
                        engine="torrent",
                    )
                    with dm._lock:
                        dm._items[item_b64.id] = item_b64
                        db.upsert_download(item_b64)
                    with patch("aether_dl.downloader.has_aria2c", return_value=True):
                        out_path = dm._download_torrent(item_b64.id, threading.Event(), threading.Event())
                        dm.torrent_rpc.add_torrent_b64.assert_called_once()
                        self.assertEqual(dm.torrent_rpc.add_torrent_b64.call_args[0][0], "AQID")
                        dm.torrent_rpc.add_magnet.assert_not_called()
                        self.assertEqual(out_path.name, "ubuntu.iso")

                        # Resuming paused GID calls unpause()
                        dm.torrent_rpc.tell_status = MagicMock(
                            side_effect=[
                                {"status": "paused"},
                                {
                                    "status": "complete",
                                    "completedLength": "512",
                                    "totalLength": "512",
                                    "downloadSpeed": "0",
                                    "uploadSpeed": "0",
                                    "uploadLength": "0",
                                    "numSeeders": "1",
                                    "connections": "1",
                                    "bittorrent": {"info": {"name": "resumed.bin"}},
                                    "files": [{"path": str(Path(tmp) / "resumed.bin")}],
                                },
                            ]
                        )
                        item_paused = DownloadItem(
                            url="magnet:?xt=urn:btih:ABCDEF",
                            resolved_url="magnet:?xt=urn:btih:ABCDEF",
                            filename="torrent-ABCDEF",
                            package_name="BitTorrent",
                            save_dir=tmp,
                            engine="torrent",
                            torrent_gid="gid_paused_1",
                        )
                        with dm._lock:
                            dm._items[item_paused.id] = item_paused
                            db.upsert_download(item_paused)
                        resumed_path = dm._download_torrent(item_paused.id, threading.Event(), threading.Event())
                        dm.torrent_rpc.unpause.assert_called_once_with("gid_paused_1")
                        self.assertEqual(resumed_path.name, "resumed.bin")
                finally:
                    dm.shutdown()
            finally:
                db.close()


if __name__ == "__main__":
    unittest.main()
