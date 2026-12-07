# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Portions contributed by flychscake under the MIT License — see LICENSE and NOTICE.
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply to N3K0CH1's work — see NOTICE.

"""Unit and integration tests for AetherDL core modules."""

from __future__ import annotations

import base64
import hashlib
import http.server
import os
import socketserver
import sys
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
        self.assertEqual(APP_VERSION, "1.7.2")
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

        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(os.environ, {"XDG_CACHE_HOME": tmp, "LOCALAPPDATA": tmp}):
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

    def test_container_codec_bitrate_and_live_catalog(self) -> None:
        from aether_dl.link_analyzer import (
            MEDIA_QUALITY_FORMATS,
            _apply_size_estimates,
            is_media_host,
            resolve_grabbed_media_selection,
        )
        from aether_dl.models import GrabbedItem
        from aether_dl.platform_utils import detect_js_runtimes

        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as fake_bin_dir:
            fake_deno = Path(fake_bin_dir) / ("deno.exe" if sys.platform == "win32" else "deno")
            fake_deno.write_text("#!/bin/sh\necho deno 2.0.0\n", encoding="utf-8")
            if sys.platform != "win32":
                fake_deno.chmod(0o755)
            orig_path = os.environ.get("PATH", "")
            try:
                with patch.dict(os.environ, {"PATH": f"{fake_bin_dir}{os.pathsep}{orig_path}"}):
                    runtimes = detect_js_runtimes(force_refresh=True)
                    self.assertIn("deno", runtimes)
            finally:
                detect_js_runtimes(force_refresh=True)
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
        from aether_dl.platform_utils import detect_js_runtimes, has_ffmpeg

        engines = get_engine_status()
        names = {e["name"]: e["available"] for e in engines}
        self.assertTrue(names.get("Multi-Chunk HTTP/HTTPS + 30+ Host Resolvers"))
        self.assertTrue(names.get("MEGA Native AES-CTR Engine"))
        self.assertTrue(
            any(k.startswith("BitTorrent Engine") for k in names)
        )
        self.assertTrue(names.get("yt-dlp Universal Media Extractor"))
        if detect_js_runtimes():
            self.assertTrue(names.get("JavaScript Runtime (YouTube EJS)"))
        if has_ffmpeg():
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
                self.assertEqual(init_data["app"]["version"], "1.7.2")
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

        missing_optional = sum(1 for v in installed.values() if v is None)
        res = check_package_updates(fetch_fn=fake_fetch)
        self.assertEqual(res["updates_available"], 1 + missing_optional)
        yt_row = next(p for p in res["packages"] if p["name"] == "yt-dlp")
        self.assertTrue(yt_row["update_available"])
        self.assertEqual(yt_row["latest_version"], "9999.01.01")
        self.assertEqual(yt_row["status"], "update_available")
        for row in res["packages"]:
            if row["name"] != "yt-dlp" and installed.get(row["name"]) is not None:
                self.assertFalse(row["update_available"], f"Unexpected update flag for {row['name']}")
                self.assertEqual(row["status"], "up_to_date")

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
        from unittest.mock import patch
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

            with (
                patch("aether_dl.cookies._capture_cookies_path", return_value=Path(tmp) / "no_capture.txt"),
                warnings.catch_warnings(record=True) as caught,
            ):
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
            patch("aether_dl.torrent_engine._ensure_aria2_dht_bootstrapped", return_value=True),
            patch.object(mgr_rpc, "_call", return_value={"version": "1.37.0"}),
        ):
            mgr_rpc.ensure_running(listen_port=6881, enable_dht=True)
            mgr_rpc._proc = None

        self.assertIn(f"--dht-entry-point={DEFAULT_DHT_ENTRY_POINT}", captured_cmd)
        self.assertTrue(any(a.startswith("--dht-file-path=") for a in captured_cmd))
        # Public trackers must be injected per-download (add_magnet / public .torrent), never globally onto private torrents
        self.assertFalse(any(a.startswith("--bt-tracker=") for a in captured_cmd))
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
                    with patch("aether_dl.downloader.has_torrent_engine", return_value=True):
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

    def test_gdrive_and_filehost_reject_html_webpages(self) -> None:
        import http.server
        import threading
        from unittest.mock import MagicMock, patch
        from aether_dl.downloader import _HtmlResponseError
        from aether_dl.host_resolvers import _resolve_gdrive, parse_gdrive_confirm_html

        # 1. parse_gdrive_confirm_html supports relative form action and uc-download-link anchors
        rel_form = (
            '<form id="download-form" action="/download" method="get">'
            '<input type="hidden" name="id" value="FID99">'
            '<input type="hidden" name="confirm" value="t">'
            "</form>"
        )
        self.assertEqual(
            parse_gdrive_confirm_html(rel_form, "https://drive.usercontent.google.com/download?id=FID99"),
            "https://drive.usercontent.google.com/download?id=FID99&confirm=t",
        )
        uc_anchor = '<a id="uc-download-link" href="/uc?export=download&confirm=t&id=FID99">Download anyway</a>'
        self.assertEqual(
            parse_gdrive_confirm_html(uc_anchor, "https://drive.google.com/uc?id=FID99"),
            "https://drive.google.com/uc?export=download&confirm=t&id=FID99",
        )

        # 2. _resolve_gdrive rejects HTML quota and login pages instead of falling back to gdrive_<id>
        def make_fake_stream(body: bytes, final_url: str, status: int = 200):
            resp = MagicMock()
            resp.status_code = status
            resp.url = final_url
            resp.headers = {"content-type": "text/html; charset=utf-8", "content-length": str(len(body))}
            resp.read.return_value = body
            cm = MagicMock()
            cm.__enter__.return_value = resp
            cm.__exit__.return_value = False
            return cm

        quota_html = b"<html><body>Too many users have viewed or downloaded this file recently.</body></html>"
        with patch("httpx.Client") as client_cls:
            client = client_cls.return_value.__enter__.return_value
            client.stream.side_effect = [
                make_fake_stream(quota_html, "https://drive.usercontent.google.com/download?id=ABC"),
                make_fake_stream(quota_html, "https://drive.google.com/uc?export=download&id=ABC&confirm=t"),
            ]
            items = _resolve_gdrive("https://drive.google.com/file/d/ABC/view")
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0].status, "error")
            self.assertTrue(items[0].can_open_browser)
            self.assertIn("quota", items[0].error.lower())

        login_html = b"<html><title>Sign in</title><body>Sign in with your Google Account</body></html>"
        with patch("httpx.Client") as client_cls:
            client = client_cls.return_value.__enter__.return_value
            client.stream.side_effect = [
                make_fake_stream(login_html, "https://accounts.google.com/v3/signin/"),
                make_fake_stream(login_html, "https://accounts.google.com/v3/signin/"),
            ]
            items = _resolve_gdrive("https://drive.google.com/file/d/XYZ/view")
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0].status, "error")
            self.assertTrue(items[0].can_open_browser)
            self.assertIn("sign-in", items[0].error.lower())

        # 3. _run_single_stream_http refuses text/html for filehost downloads when expect_file=True
        class _HtmlHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = b"<html><body>Webpage instead of binary</body></html>" * 40
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format, *args):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HtmlHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                db = Database(Path(tmp) / "htmlguard.db")
                try:
                    cfg = AppSettings(download_dir=tmp, notifications=False)
                    dm = DownloadManager(db, cfg)
                    try:
                        part = Path(tmp) / "gdrive_TEST.aetherpart"
                        with self.assertRaises(_HtmlResponseError) as ctx:
                            dm._run_single_stream_http(
                                "dl_html_1",
                                f"http://127.0.0.1:{srv.server_port}/view",
                                {},
                                part,
                                False,
                                threading.Event(),
                                threading.Event(),
                                lambda: False,
                                host_key="gdrive",
                                expect_file=True,
                            )
                        self.assertIn("webpage instead of the file", str(ctx.exception).lower())
                        self.assertFalse(part.exists())
                    finally:
                        dm.shutdown()
                finally:
                    db.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_all_file_hosters_coverage_and_html_rejection(self) -> None:
        from unittest.mock import MagicMock, patch
        from aether_dl.debrid import DEBRID_ONLY_DOMAINS
        from aether_dl.host_resolvers import FILE_HOST_DOMAINS, is_file_host, resolve_file_host

        sample_urls: dict[str, str] = {
            "mediafire.com": "https://www.mediafire.com/file/abc123/pack.zip/file",
            "drive.google.com": "https://drive.google.com/file/d/1AbCDefGhIjkLmNoP/view",
            "docs.google.com": "https://docs.google.com/uc?id=1AbCDefGhIjkLmNoP&export=download",
            "drive.usercontent.google.com": "https://drive.usercontent.google.com/download?id=1AbCDefGhIjkLmNoP&export=download&confirm=t",
            "gofile.io": "https://gofile.io/d/AbCdEf",
            "pixeldrain.com": "https://pixeldrain.com/u/AbCdEf12",
            "archive.org": "https://archive.org/details/sample-iso",
            "krakenfiles.com": "https://krakenfiles.com/view/abc123/file.html",
            "workupload.com": "https://workupload.com/file/uJCtS9mzvkJ",
            "fuckingfast.co": "https://fuckingfast.co/xyz12345",
            "1fichier.com": "https://1fichier.com/?abcdefghij",
            "filebin.net": "https://filebin.net/bin12345/archive.zip",
            "catbox.moe": "https://catbox.moe/abc123.zip",
            "files.catbox.moe": "https://files.catbox.moe/abc123.zip",
            "litterbox.catbox.moe": "https://litterbox.catbox.moe/abc123.zip",
            "0x0.st": "https://0x0.st/abcd.bin",
            "transfer.sh": "https://transfer.sh/abc/file.zip",
            "sourceforge.net": "https://sourceforge.net/projects/demo/files/app.tar.gz/download",
            "dropbox.com": "https://www.dropbox.com/scl/fi/abcdef12345/archive.7z?dl=0",
            "github.com": "https://github.com/N3K0CH1/AetherDL/blob/main/README.md",
            "gitlab.com": "https://gitlab.com/group/proj/-/blob/main/archive.zip",
            "codeberg.org": "https://codeberg.org/user/repo/src/branch/main/file.zip",
            "huggingface.co": "https://huggingface.co/org/model/blob/main/weights.bin",
            "buzzheavier.com": "https://buzzheavier.com/o8o4gv15b8qd",
            "bunkr.si": "https://bunkr.si/f/demo1234",
            "bunkr.sk": "https://bunkr.sk/f/demo1234",
            "bunkr.cr": "https://bunkr.cr/f/demo1234",
            "bunkr.la": "https://bunkr.la/f/demo1234",
            "bunkr.ph": "https://bunkr.ph/f/demo1234",
            "bunkr.black": "https://bunkr.black/f/demo1234",
            "bunkr.red": "https://bunkr.red/f/demo1234",
            "cyberdrop.me": "https://cyberdrop.me/a/demo1234",
            "cyberdrop.cr": "https://cyberdrop.cr/a/demo1234",
            "onedrive.live.com": "https://onedrive.live.com/download?cid=123&resid=456",
            "1drv.ms": "https://1drv.ms/u/s!DemoShareToken",
            "mega.nz": "https://mega.nz/file/AbCdEfGh#1234567890abcdef123456",
            "mega.co.nz": "https://mega.co.nz/#!AbCdEfGh!1234567890abcdef123456",
            "disk.yandex.com": "https://disk.yandex.com/d/AbCdEfGh",
            "disk.yandex.ru": "https://disk.yandex.ru/i/AbCdEfGh",
            "yadi.sk": "https://yadi.sk/d/AbCdEfGh",
            "pcloud.link": "https://u.pcloud.link/publink/show?code=XZdemo123",
            "pcloud.com": "https://my.pcloud.com/publink/show?code=XZdemo123",
            "swisstransfer.com": "https://www.swisstransfer.com/d/00000000-0000-0000-0000-000000000000",
            "modrinth.com": "https://modrinth.com/mod/sodium",
            "qiwi.gg": "https://qiwi.gg/file/abc123-demo",
            "vikingfile.com": "https://vikingfile.com/f/demo12345",
            "vik1ngf1le.online": "https://vik1ngf1le.online/f/J4SG3NSvoy",
            "vikingf1le.us.to": "https://vikingf1le.us.to/f/demo12345",
            "vikingfile.org": "https://vikingfile.org/f/demo12345",
            "send.cm": "https://send.cm/abcdef123456",
            "send.now": "https://send.now/abcdef123456",
            "anondrop.net": "https://anondrop.net/123456789/file.zip",
            "uguu.se": "https://uguu.se/abc123.bin",
            "pomf2.lain.la": "https://pomf2.lain.la/f/abc123.bin",
            "qu.ax": "https://qu.ax/abcd.bin",
            "bashupload.com": "https://bashupload.com/abc/file.bin",
            "temp.sh": "https://temp.sh/abc/file.bin",
            "box.com": "https://app.box.com/s/abcdef123456789",
            "cloud.mail.ru": "https://cloud.mail.ru/public/AbCd/EfGh1234",
            "datanodes.to": "https://datanodes.to/abcdef123456",
        }
        for dom in DEBRID_ONLY_DOMAINS:
            sample_urls.setdefault(dom, f"https://{dom}/file/demo123/archive.rar")

        # 1. Assert 100% of FILE_HOST_DOMAINS are covered and matched by is_file_host()
        missing = [d for d in FILE_HOST_DOMAINS if d not in sample_urls]
        self.assertEqual(missing, [], f"Missing hoster coverage for: {missing}")

        html_body = b"<html><title>Just a moment...</title><body>Verify you are human</body></html>"

        def _fake_resp(final_url: str) -> MagicMock:
            resp = MagicMock()
            resp.status_code = 200
            resp.url = final_url
            resp.headers = {"content-type": "text/html; charset=utf-8", "content-length": str(len(html_body))}
            resp.content = html_body
            resp.text = html_body.decode("utf-8")
            resp.read.return_value = html_body
            resp.json.side_effect = ValueError("not json")
            return resp

        def _fake_stream(method_or_url: str, maybe_url: str | None = None, **_kw: Any):
            u = maybe_url or method_or_url
            cm = MagicMock()
            cm.__enter__.return_value = _fake_resp(str(u))
            cm.__exit__.return_value = False
            return cm

        def _fake_probe(url: str, **_kw: Any) -> dict[str, Any]:
            return {
                "resolved_url": url,
                "filename": "page.html",
                "content_length": len(html_body),
                "supports_range": False,
                "content_type": "text/html; charset=utf-8",
                "is_html": True,
                "status_code": 200,
            }

        with (
            patch("aether_dl.host_resolvers.probe_http", side_effect=_fake_probe),
            patch("httpx.Client") as client_cls,
        ):
            client = client_cls.return_value.__enter__.return_value
            client.get.side_effect = lambda u, **_kw: _fake_resp(str(u))
            client.post.side_effect = lambda u, **_kw: _fake_resp(str(u))
            client.head.side_effect = lambda u, **_kw: _fake_resp(str(u))
            client.stream.side_effect = _fake_stream
            client.cookies = {}

            for dom in FILE_HOST_DOMAINS:
                url = sample_urls[dom]
                self.assertTrue(is_file_host(url), f"is_file_host returned False for {dom}: {url}")
                if dom in ("mega.nz", "mega.co.nz"):
                    continue
                res = resolve_file_host(url) or []
                ready_items = [it for it in res if it.status == "ready"]
                self.assertEqual(
                    ready_items,
                    [],
                    f"Hoster {dom} returned ready item instead of rejecting HTML page: {ready_items}",
                )

    def test_v115_capture_ad_guard_cookie_merge_and_magnet_cache(self) -> None:
        import base64
        import hashlib
        import json
        from unittest.mock import MagicMock, patch
        from aether_dl.cookies import clear_capture_cookies, load_cookie_jar, save_capture_cookies
        from aether_dl.torrent_engine import (
            analyze_torrent_source,
            fetch_magnet_torrent_bytes,
            parse_torrent_bytes,
        )
        from aether_dl.web_capture import CONTENT_BLOCKER_RULES_JSON, is_allowed_capture_navigation

        # 1. Popup/redirect blocker blocks third-party ad domains and allows same-site + auth
        self.assertFalse(
            is_allowed_capture_navigation(
                "https://go-ef07.ucaydv87.shop/?1a94b06=ff10d0fc&data=abc",
                "https://buzzheavier.com/o8o4gv15b8qd",
            )
        )
        self.assertTrue(
            is_allowed_capture_navigation(
                "https://buzzheavier.com/o8o4gv15b8qd/download",
                "https://buzzheavier.com/o8o4gv15b8qd",
            )
        )
        self.assertTrue(
            is_allowed_capture_navigation(
                "https://challenges.cloudflare.com/turnstile/v0/api.js",
                "https://workupload.com/file/uJCtS9mzvkJ",
            )
        )
        self.assertTrue(
            is_allowed_capture_navigation(
                "https://accounts.google.com/v3/signin",
                "https://drive.google.com/file/d/123/view",
            )
        )

        # Content blocker rules parse as valid WebKit JSON rules and never block Cloudflare Turnstile
        rules = json.loads(CONTENT_BLOCKER_RULES_JSON)
        self.assertIsInstance(rules, list)
        self.assertGreaterEqual(len(rules), 10)
        filters = " ".join(r["trigger"]["url-filter"] for r in rules)
        self.assertNotIn("cloudflare", filters)
        self.assertIn("fundingchoicesmessages", filters)

        # 2. Capture session cookies persist and merge even when source == "none"
        with tempfile.TemporaryDirectory() as tmp_cache:
            with patch.dict(os.environ, {"XDG_CACHE_HOME": tmp_cache, "LOCALAPPDATA": tmp_cache}):
                clear_capture_cookies()
                save_capture_cookies(
                    [
                        {
                            "domain": ".workupload.com",
                            "path": "/",
                            "name": "cf_clearance",
                            "value": "solved_token_123",
                            "secure": True,
                            "http_only": True,
                            "expires": 1893456000,
                        }
                    ]
                )
                jar = load_cookie_jar("none")
                self.assertIsNotNone(jar)
                assert jar is not None
                ck_map = {c.name: c for c in jar}
                self.assertEqual(ck_map["cf_clearance"].value, "solved_token_123")
                self.assertTrue(ck_map["cf_clearance"].has_nonstandard_attr("HttpOnly"))
                clear_capture_cookies()
                self.assertIsNone(load_cookie_jar("none"))

        # 3. Verified magnet metadata resolution via SHA-1 info_hash check
        def _benc(obj: object) -> bytes:
            if isinstance(obj, int):
                return f"i{obj}e".encode("ascii")
            if isinstance(obj, bytes):
                return f"{len(obj)}:".encode("ascii") + obj
            if isinstance(obj, str):
                b = obj.encode("utf-8")
                return f"{len(b)}:".encode("ascii") + b
            if isinstance(obj, dict):
                items = sorted((k.encode("utf-8") if isinstance(k, str) else k, v) for k, v in obj.items())
                return b"d" + b"".join(_benc(k) + _benc(v) for k, v in items) + b"e"
            raise TypeError(type(obj))

        info_dict = {
            "name": "ArchLinux-2026.12.iso",
            "piece length": 262144,
            "pieces": b"\x01" * 20,
            "length": 1_234_567_890,
        }
        valid_torrent = _benc({"announce": "udp://tracker.opentrackr.org:1337/announce", "info": info_dict})
        real_hash = hashlib.sha1(_benc(info_dict)).hexdigest()
        wrong_hash = "0" * 40

        fake_resp = MagicMock()
        fake_resp.status_code = 200
        fake_resp.content = valid_torrent
        with patch("httpx.Client") as client_cls:
            client_cls.return_value.__enter__.return_value.get.return_value = fake_resp
            self.assertEqual(fetch_magnet_torrent_bytes(real_hash), valid_torrent)
            self.assertIsNone(fetch_magnet_torrent_bytes(wrong_hash))

        with (
            patch("aether_dl.torrent_engine.fetch_magnet_torrent_bytes", return_value=valid_torrent),
            patch("aether_dl.torrent_engine.has_aria2c", return_value=True),
        ):
            staged = analyze_torrent_source(f"magnet:?xt=urn:btih:{real_hash}")
            self.assertEqual(len(staged), 1)
            self.assertEqual(staged[0].filename, "ArchLinux-2026.12.iso")
            self.assertEqual(staged[0].size_bytes, 1_234_567_890)
            self.assertTrue(staged[0].resolved_url.startswith("torrent-b64://"))
            decoded = parse_torrent_bytes(base64.b64decode(staged[0].resolved_url[len("torrent-b64://"):]))
            self.assertEqual(decoded["info_hash"].lower(), real_hash.lower())

    def test_v116_mega_skips_cookies_negative_cache_and_new_hosts(self) -> None:
        from unittest.mock import MagicMock, patch
        from aether_dl import cookies as ck_mod
        from aether_dl.debrid import is_debrid_only_host
        from aether_dl.host_resolvers import is_file_host, resolve_file_host
        from aether_dl.link_analyzer import analyze_url
        from aether_dl.models import GrabbedItem

        # 1. MEGA URL analysis skips browser keyring cookie loading completely
        mega_item = GrabbedItem(
            url="https://mega.nz/file/AbCdEf#1234567890",
            filename="pack.zip",
            package_name="MEGA",
            engine="mega",
            status="ready",
        )
        with (
            patch("aether_dl.link_analyzer.load_cookie_jar") as mock_load_ck,
            patch("aether_dl.link_analyzer.resolve_mega_url", return_value=[mega_item]) as mock_mega,
        ):
            out = analyze_url("https://mega.nz/file/AbCdEf#1234567890", cookies_browser="chrome")
            mock_mega.assert_called_once()
            mock_load_ck.assert_not_called()
            self.assertEqual(len(out), 1)
            self.assertEqual(out[0].filename, "pack.zip")

        # 2. Failed browser cookie extraction is negative-cached unless force=True
        with ck_mod._lock:
            ck_mod._cache.clear()
        with patch.object(
            ck_mod,
            "_from_browser",
            return_value=ck_mod.CookieResult(False, message="Keyring broken pipe", source="Google Chrome"),
        ) as mock_fb:
            res1 = ck_mod.prepare("chrome")
            res2 = ck_mod.prepare("chrome")
            self.assertFalse(res1.ok)
            self.assertEqual(res2.message, "Keyring broken pipe")
            self.assertEqual(mock_fb.call_count, 1)

            res3 = ck_mod.prepare("chrome", force=True)
            self.assertFalse(res3.ok)
            self.assertEqual(mock_fb.call_count, 2)
        with ck_mod._lock:
            ck_mod._cache.clear()

        # 3. All 6 reported filehosts map cleanly to in-app Verify & Debrid error items
        reported_urls = [
            "https://katfile.biz/jp14ewogtwd0",
            "https://rapidgator.net/file/0a97ec04a7141b147e0b92122f0cc9b6/G-RJ01555449-OB.rar.html",
            "https://dailyuploads.net/xzmnm3c5gkxr",
            "https://usersdrive.com/utvmq35boa7q",
            "https://fileq.net/13x2ajgtsjhe",
            "https://ddownload.com/9n9lguax3md8",
        ]
        for u in reported_urls:
            self.assertTrue(is_file_host(u), f"is_file_host should be True for {u}")
            self.assertTrue(is_debrid_only_host(u), f"is_debrid_only_host should be True for {u}")
            items = resolve_file_host(u) or []
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0].status, "error")
            self.assertTrue(items[0].can_open_browser)
            self.assertIn("Verify in App", items[0].error)

    def test_v117_hidden_first_probe_classifier_and_js(self) -> None:
        from unittest.mock import MagicMock
        from aether_dl.web_capture import (
            HIDDEN_PROBE_JS,
            CaptureSessionManager,
            classify_hidden_probe_action,
        )

        # 1. Pure classifier mapping
        self.assertEqual(
            classify_hidden_probe_action('{"state":"human_gate","reason":"human_verification"}'),
            "reveal",
        )
        self.assertEqual(
            classify_hidden_probe_action('{"state":"clicked","reason":"auto_clicked_download"}'),
            "wait_download",
        )
        self.assertEqual(
            classify_hidden_probe_action('{"state":"already_clicked"}'),
            "wait_download",
        )
        self.assertEqual(classify_hidden_probe_action('{"state":"no_button"}'), "retry_or_reveal")
        self.assertEqual(classify_hidden_probe_action("invalid-json"), "retry_or_reveal")

        # 2. HIDDEN_PROBE_JS checks human gates before any button click
        gate_idx = HIDDEN_PROBE_JS.find("cf-turnstile")
        click_idx = HIDDEN_PROBE_JS.find("el.click()")
        self.assertNotEqual(gate_idx, -1)
        self.assertNotEqual(click_idx, -1)
        self.assertLess(gate_idx, click_idx)
        for token in ("h-captcha", "g-recaptcha", "are you a human"):
            self.assertIn(token, HIDDEN_PROBE_JS)

        # 3. CaptureSessionManager hidden-first state transitions
        dummy_bridge = MagicMock()
        mgr = CaptureSessionManager(MagicMock(), dummy_bridge)
        fake_win = MagicMock()
        mgr._window = fake_win
        mgr._hidden_mode = True

        # Auto-clicked download keeps window hidden while awaiting download-started
        mgr._handle_hidden_probe_result('{"state":"clicked"}')
        fake_win.present.assert_not_called()
        self.assertTrue(mgr._hidden_mode)

        # Human gate immediately reveals the already-loaded window
        mgr._handle_hidden_probe_result('{"state":"human_gate"}')
        fake_win.present.assert_called_once()
        self.assertFalse(mgr._hidden_mode)
        mgr._cancel_hidden_timers()

    def test_v120_chunk_downshift_host_caps_and_default_3(self) -> None:
        import http.server
        import threading
        from aether_dl.downloader import SINGLE_CONNECTION_HOSTS

        self.assertEqual(AppSettings().chunks_per_download, 3)
        self.assertIn("rapidgator", SINGLE_CONNECTION_HOSTS)
        self.assertIn("nitroflare", SINGLE_CONNECTION_HOSTS)

        payload = os.urandom(1_500_000)

        class _StrictSingleConnHandler(http.server.BaseHTTPRequestHandler):
            def do_HEAD(self):
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Accept-Ranges", "bytes")
                self.end_headers()

            def do_GET(self):
                rng = self.headers.get("Range") or ""
                if rng and not rng.startswith("bytes=0-"):
                    # Strict free host rejects parallel chunks with HTTP 503
                    self.send_response(503)
                    self.end_headers()
                    return
                if rng.startswith("bytes=0-") and not rng.endswith("-"):
                    # Single-stream request without upper bound works fine
                    self.send_response(206)
                    self.send_header("Content-Length", str(len(payload)))
                    self.send_header("Content-Range", f"bytes 0-{len(payload)-1}/{len(payload)}")
                    self.end_headers()
                    self.wfile.write(payload)
                    return
                if rng.startswith("bytes=0-"):
                    # Chunk 0 of multi-chunk fails 503 too or gets cancelled on downshift
                    self.send_response(503)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, format, *args):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _StrictSingleConnHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                db = Database(Path(tmp) / "downshift.db")
                try:
                    cfg = AppSettings(download_dir=tmp, chunks_per_download=3, notifications=False, auto_extract=False)
                    dm = DownloadManager(db, cfg)
                    try:
                        # No static blacklist caps dailyuploads/usersdrive; runtime caps & Debrid CDN hints work dynamically
                        self.assertEqual(dm._effective_chunks_for_item("https://dailyuploads.net/abc", "https://s1.dailyuploads.net/file.rar", "dailyuploads", 6), 6)
                        self.assertEqual(dm._effective_chunks_for_item("https://usersdrive.com/xyz", "https://usersdrive.com/d/file.rar", "usersdrive", 6), 6)
                        dm._record_runtime_host_cap(("dailyuploads",), 1)
                        self.assertEqual(dm._effective_chunks_for_item("https://dailyuploads.net/abc", "https://s1.dailyuploads.net/file.rar", "dailyuploads", 6), 1)
                        self.assertEqual(dm._effective_chunks_for_item("https://dailyuploads.net/abc", "https://1-2.download.real-debrid.com/d/file.rar", "dailyuploads", 6), 6)

                        # Unknown host returning HTTP 503 on chunk >0 dynamically downshifts to 1 stream & completes
                        item = DownloadItem(
                            url=f"http://127.0.0.1:{srv.server_port}/strict_file.rar",
                            filename="strict_file.rar",
                            package_name="StrictHost",
                            save_dir=tmp,
                            total_bytes=len(payload),
                            supports_range=True,
                            auto_extract=False,
                        )
                        dm.enqueue_items([item])
                        deadline = time.monotonic() + 8.0
                        snap_row = {}
                        while time.monotonic() < deadline:
                            snap_row = next(d for d in dm.get_snapshot()["downloads"] if d["id"] == item.id)
                            if snap_row["status"] in ("completed", "failed"):
                                break
                            time.sleep(0.05)

                        self.assertEqual(snap_row.get("status"), "completed", f"Unexpected status: {snap_row}")
                        out_file = Path(tmp) / "strict_file.rar"
                        self.assertTrue(out_file.exists())
                        self.assertEqual(out_file.read_bytes(), payload)
                        self.assertIn("127.0.0.1", dm._single_conn_hosts)
                    finally:
                        dm.shutdown()
                finally:
                    db.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_v120_youtube_bidirectional_codec_container_picker(self) -> None:
        from aether_dl.link_analyzer import resolve_grabbed_media_selection
        from aether_dl.models import GrabbedItem

        g = GrabbedItem(
            url="https://www.youtube.com/watch?v=demo123",
            filename="Demo Video.mp4",
            package_name="YouTube",
            engine="ytdlp",
            duration=120,
            media_streams=[
                {"format_id": "399", "ext": "mp4", "height": 1080, "fps": 60, "vcodec": "av1", "vcodec_label": "AV1", "tbr_kbps": 1800, "filesize": 25_000_000, "estimated": False, "has_audio": False, "direct": 1},
                {"format_id": "248", "ext": "webm", "height": 1080, "fps": 30, "vcodec": "vp9", "vcodec_label": "VP9", "tbr_kbps": 1500, "filesize": 20_000_000, "estimated": False, "has_audio": False, "direct": 1},
                {"format_id": "398", "ext": "webm", "height": 1080, "fps": 60, "vcodec": "av1", "vcodec_label": "AV1", "tbr_kbps": 1600, "filesize": 21_000_000, "estimated": False, "has_audio": False, "direct": 1},
            ],
            audio_streams=[
                {"format_id": "140", "ext": "m4a", "acodec": "mp4a", "abr_kbps": 128, "filesize": 2_000_000, "estimated": False},
                {"format_id": "251", "ext": "webm", "acodec": "opus", "abr_kbps": 160, "filesize": 2_400_000, "estimated": False},
            ],
            selected_container="auto",
            selected_format="1080p",
            selected_codec="auto",
        )
        resolve_grabbed_media_selection(g)
        auto_opt = next(c for c in g.available_containers if c["id"] == "auto")
        self.assertTrue(auto_opt["label"].startswith("Auto ("))

        # Picking VP9 when container is Auto switches Container -> WebM automatically while keeping MP4 selectable
        g.selected_codec = "vp9"
        resolve_grabbed_media_selection(g, changed_field="codec")
        self.assertEqual(g.selected_container, "webm")
        self.assertEqual(g.selected_codec, "vp9")
        self.assertEqual(Path(g.filename).suffix, ".webm")
        self.assertIn("mp4", {c["id"] for c in g.available_containers})

        # Switching Container -> MP4 pivots Codec to AV1 (the only codec in MP4)
        g.selected_container = "mp4"
        resolve_grabbed_media_selection(g, changed_field="container")
        self.assertEqual(g.selected_codec, "av1")
        self.assertEqual(Path(g.filename).suffix, ".mp4")

    def test_v120_torrent_tracker_injection_and_aria2_identity(self) -> None:
        import sys
        import types
        from unittest.mock import MagicMock, patch
        from aether_dl.torrent_engine import (
            DEFAULT_PUBLIC_TRACKERS,
            Aria2RpcManager,
            create_torrent_backend,
            inject_trackers_into_torrent,
            parse_magnet_url,
            parse_torrent_bytes,
        )

        # 1. Magnet URI tracker extraction
        tr_url = "https%3A%2F%2Ftracker.example.org%2Fannounce"
        mag = parse_magnet_url(f"magnet:?xt=urn:btih:ABCDEF0123456789ABCDEF0123456789ABCDEF01&dn=Demo&tr={tr_url}")
        self.assertEqual(mag["trackers"], ["https://tracker.example.org/announce"])

        # 2. inject_trackers_into_torrent preserves info_hash & injects trackers cleanly on public vs private torrents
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

        pub_raw = _benc({"info": {"name": "topaz.bin", "piece length": 65536, "pieces": b"\x02" * 20, "length": 1024}})
        pub_orig_hash = parse_torrent_bytes(pub_raw)["info_hash"]
        pub_injected = inject_trackers_into_torrent(pub_raw, ["udp://custom.tracker:80/announce"])
        self.assertEqual(parse_torrent_bytes(pub_injected)["info_hash"], pub_orig_hash)
        self.assertIn(b"udp://custom.tracker:80/announce", pub_injected)
        self.assertIn(DEFAULT_PUBLIC_TRACKERS[0].encode("utf-8"), pub_injected)

        priv_raw = _benc({"info": {"name": "priv.bin", "piece length": 65536, "pieces": b"\x03" * 20, "length": 1024, "private": 1}})
        priv_injected = inject_trackers_into_torrent(priv_raw, ["https://priv.tracker/ann"])
        self.assertIn(b"https://priv.tracker/ann", priv_injected)
        self.assertNotIn(DEFAULT_PUBLIC_TRACKERS[0].encode("utf-8"), priv_injected)

        # 3. aria2c must NOT spoof qBittorrent peer-id
        rpc = Aria2RpcManager()
        cmd_args: list[str] = []

        class _Proc:
            def poll(self):
                return None

        with (
            patch("shutil.which", return_value="/usr/bin/aria2c"),
            patch("subprocess.Popen", side_effect=lambda c, **_: (cmd_args.extend(c), _Proc())[1]),
            patch.object(rpc, "_call", return_value={"version": "1.37.0"}),
        ):
            rpc.ensure_running()
            rpc._proc = None
        self.assertFalse(any("--peer-id-prefix" in a or "--peer-agent" in a for a in cmd_args))

        # 4. LibtorrentSessionManager works when libtorrent module is present
        fake_lt = types.ModuleType("libtorrent")
        fake_handle = MagicMock()
        fake_handle.is_valid.return_value = True
        fake_handle.has_metadata.return_value = True
        fake_handle.status.return_value = MagicMock(
            error="",
            errc=MagicMock(value=MagicMock(return_value=0)),
            total_wanted=2048,
            total_wanted_done=1024,
            total_payload_upload=128,
            download_rate=4096,
            upload_rate=512,
            num_peers=8,
            num_seeds=3,
            paused=False,
            is_finished=False,
            name="Topaz Gigapixel Pro 1.5.1",
        )
        fake_ses = MagicMock()
        fake_ses.add_torrent.return_value = fake_handle
        fake_lt.session = MagicMock(return_value=fake_ses)  # type: ignore[attr-defined]
        fake_lt.parse_magnet_uri = MagicMock(return_value=MagicMock(trackers=[]))  # type: ignore[attr-defined]
        with patch.dict(sys.modules, {"libtorrent": fake_lt}):
            backend = create_torrent_backend()
            backend.ensure_running()
            gid = backend.add_magnet("magnet:?xt=urn:btih:1234", "/tmp")
            st = backend.tell_status(gid)
            self.assertEqual(st["status"], "active")
            self.assertEqual(st["totalLength"], "2048")
            self.assertEqual(st["numSeeders"], "3")
            backend.pause(gid)
            fake_handle.pause.assert_called_once()
            backend.shutdown()

    def test_v120_viking_mirrors_shortener_unwrap_and_ad_url_guard(self) -> None:
        from unittest.mock import MagicMock, patch
        from aether_dl.host_resolvers import is_file_host
        from aether_dl.link_analyzer import analyze_url, is_ad_shortener_host, unwrap_redirect_chain
        from aether_dl.web_capture import is_known_ad_url, should_use_hidden_first

        # 1. VikingFile mirror recognition
        self.assertTrue(is_file_host("https://vik1ngf1le.online/J4SG3NSvoy"))
        self.assertTrue(is_ad_shortener_host("https://ouo.io/abc123"))

        # 2. Tier-1 static unwrap (302 bit.ly -> base64 ?url=...) and Tier-2 ad gate detection
        r_302 = MagicMock()
        r_302.status_code = 302
        r_302.headers = {"location": "https://redirect.example/go?url=aHR0cHM6Ly9tZWRpYWZpcmUuY29tL2ZpbGUveHl6L3BhY2suemlwL2ZpbGU"}
        r_302.text = ""
        with patch("httpx.Client") as c_cls:
            c_cls.return_value.__enter__.return_value.get.return_value = r_302
            final_u, needs_ui = unwrap_redirect_chain("https://bit.ly/3test")
            self.assertEqual(final_u, "https://mediafire.com/file/xyz/pack.zip/file")
            self.assertFalse(needs_ui)

        r_ouo = MagicMock()
        r_ouo.status_code = 200
        r_ouo.headers = {"content-type": "text/html"}
        r_ouo.text = "<html><body>Click I am human</body></html>"
        with patch("httpx.Client") as c_cls:
            c_cls.return_value.__enter__.return_value.get.return_value = r_ouo
            final_ad, needs_ad = unwrap_redirect_chain("https://ouo.io/abc123")
            self.assertEqual(final_ad, "https://ouo.io/abc123")
            self.assertTrue(needs_ad)

        # 3. analyze_url rejects unrecognized HTML webpage at Step 7 instead of staging ready item
        with (
            patch("aether_dl.link_analyzer.probe_http", return_value={
                "resolved_url": "https://unknown-mirror.example/file/abc",
                "filename": "abc",
                "content_length": 650000,
                "supports_range": False,
                "content_type": "text/html; charset=utf-8",
                "is_html": True,
                "is_attachment": False,
                "status_code": 200,
            }),
            patch("aether_dl.link_analyzer._analyze_with_ytdlp", return_value=[]),
            patch("aether_dl.link_analyzer._scrape_download_links", return_value=[]),
        ):
            items = analyze_url("https://unknown-mirror.example/file/abc")
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0].status, "error")
            self.assertTrue(items[0].can_open_browser)

        # 4. Ad URL filter vs real CDN, and background-first Flow Assistant vs shortener/sign-in gates
        self.assertTrue(is_known_ad_url("https://go-ef07.ucaydv87.shop/?1a94b06=ff10d0fc"))
        self.assertFalse(is_known_ad_url("https://cdn-eu1.b-cdn.net/files/archive.rar"))
        self.assertTrue(should_use_hidden_first("https://buzzheavier.com/o8o4gv15b8qd", "Blocked by Cloudflare anti-bot challenge"))
        self.assertFalse(should_use_hidden_first("https://drive.google.com/file/d/1", "Sign-in required to access file"))
        self.assertFalse(should_use_hidden_first("https://ouo.io/abc123", ""))
        self.assertTrue(should_use_hidden_first("https://plain-js-host.example/dl/file", "Could not locate download link"))

    def test_v121_detect_torrent_engines_priority_and_selection(self) -> None:
        from unittest.mock import patch
        from aether_dl.torrent_engine import detect_torrent_engines

        with (
            patch("aether_dl.torrent_engine.has_libtorrent", return_value=True),
            patch("aether_dl.torrent_engine._import_libtorrent", return_value=None),
            patch("aether_dl.torrent_engine.has_qbittorrent", return_value=True),
            patch("aether_dl.torrent_engine.has_transmission", return_value=True),
            patch("aether_dl.torrent_engine.has_rtorrent", return_value=True),
            patch("aether_dl.torrent_engine.has_aria2c", return_value=True),
            patch("aether_dl.torrent_engine._probe_binary_version", return_value="1.0.0"),
            patch("aether_dl.torrent_engine.detect_system_libtorrent_libs", return_value={"rasterbar_so": True, "rakshasa_so": True}),
        ):
            info_auto = detect_torrent_engines("auto")
            self.assertEqual(
                [e["id"] for e in info_auto["engines"]],
                ["libtorrent", "qbittorrent", "transmission", "rtorrent", "aria2c"],
            )
            self.assertEqual(info_auto["best_engine"], "libtorrent")
            self.assertEqual(info_auto["active_engine"], "libtorrent")

            info_rt = detect_torrent_engines("rtorrent")
            self.assertEqual(info_rt["best_engine"], "libtorrent")
            self.assertEqual(info_rt["active_engine"], "rtorrent")

        with (
            patch("aether_dl.torrent_engine.has_libtorrent", return_value=False),
            patch("aether_dl.torrent_engine.has_qbittorrent", return_value=False),
            patch("aether_dl.torrent_engine.has_transmission", return_value=True),
            patch("aether_dl.torrent_engine.has_rtorrent", return_value=True),
            patch("aether_dl.torrent_engine.has_aria2c", return_value=True),
            patch("aether_dl.torrent_engine._probe_binary_version", return_value="4.0"),
            patch("aether_dl.torrent_engine.detect_system_libtorrent_libs", return_value={"rasterbar_so": False, "rakshasa_so": True}),
        ):
            # Best falls through to transmission; choosing unavailable libtorrent falls back to best
            info_tr = detect_torrent_engines("auto")
            self.assertEqual(info_tr["best_engine"], "transmission")
            self.assertEqual(info_tr["active_engine"], "transmission")

            info_fallback = detect_torrent_engines("libtorrent")
            self.assertEqual(info_fallback["best_engine"], "transmission")
            self.assertEqual(info_fallback["active_engine"], "transmission")

            info_aria = detect_torrent_engines("aria2c")
            self.assertEqual(info_aria["active_engine"], "aria2c")

    def test_v121_torrent_engine_setting_persists_and_switches_backend(self) -> None:
        from unittest.mock import patch
        from aether_dl.torrent_engine import (
            Aria2RpcManager,
            LibtorrentSessionManager,
            QBittorrentRpcManager,
            RtorrentSessionManager,
            TransmissionRpcManager,
            create_torrent_backend,
        )

        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "bt_settings.db")
            try:
                cfg = AppSettings(download_dir=tmp, torrent_engine="rtorrent")
                db.save_settings(cfg)
                loaded = db.load_settings()
                self.assertEqual(loaded.torrent_engine, "rtorrent")

                invalid = AppSettings.from_dict({"torrent_engine": "nonexistent_client"})
                self.assertEqual(invalid.torrent_engine, "auto")
            finally:
                db.close()

        with (
            patch("aether_dl.torrent_engine.has_libtorrent", return_value=True),
            patch("aether_dl.torrent_engine.has_qbittorrent", return_value=True),
            patch("aether_dl.torrent_engine.has_transmission", return_value=True),
            patch("aether_dl.torrent_engine.has_rtorrent", return_value=True),
            patch("aether_dl.torrent_engine.has_aria2c", return_value=True),
            patch("aether_dl.torrent_engine._import_libtorrent", return_value=None),
            patch("aether_dl.torrent_engine._probe_binary_version", return_value="1.0"),
            patch("aether_dl.torrent_engine.detect_system_libtorrent_libs", return_value={"rasterbar_so": False, "rakshasa_so": False}),
        ):
            self.assertIsInstance(create_torrent_backend("auto"), LibtorrentSessionManager)
            self.assertIsInstance(create_torrent_backend("qbittorrent"), QBittorrentRpcManager)
            self.assertIsInstance(create_torrent_backend("transmission"), TransmissionRpcManager)
            self.assertIsInstance(create_torrent_backend("rtorrent"), RtorrentSessionManager)
            self.assertIsInstance(create_torrent_backend("aria2c"), Aria2RpcManager)

    def test_v121_transmission_rpc_409_handshake_and_status(self) -> None:
        from unittest.mock import MagicMock, patch
        from aether_dl.torrent_engine import TransmissionRpcManager

        mgr = TransmissionRpcManager()
        mgr._rpc_url = "http://127.0.0.1:9091/transmission/rpc"

        r_409 = MagicMock(status_code=409, headers={"X-Transmission-Session-Id": "sess-xyz-123"})
        r_add = MagicMock(status_code=200)
        r_add.json.return_value = {
            "result": "success",
            "arguments": {"torrent-added": {"hashString": "abcdef1234567890abcdef1234567890abcdef12"}},
        }
        r_get = MagicMock(status_code=200)
        r_get.json.return_value = {
            "result": "success",
            "arguments": {
                "torrents": [
                    {
                        "hashString": "abcdef1234567890abcdef1234567890abcdef12",
                        "name": "Debian.iso",
                        "status": 4,
                        "totalSize": 10000,
                        "sizeWhenDone": 10000,
                        "leftUntilDone": 2500,
                        "uploadedEver": 1200,
                        "rateDownload": 500000,
                        "rateUpload": 50000,
                        "peersConnected": 14,
                        "peersSendingToUs": 5,
                        "error": 0,
                        "errorString": "",
                        "isFinished": False,
                    }
                ]
            },
        }
        with patch("httpx.Client") as client_cls:
            post_mock = client_cls.return_value.__enter__.return_value.post
            post_mock.side_effect = [r_409, r_add, r_get]
            gid = mgr.add_magnet("magnet:?xt=urn:btih:ABCDEF1234567890ABCDEF1234567890ABCDEF12", "/tmp")
            self.assertEqual(gid, "abcdef1234567890abcdef1234567890abcdef12")
            self.assertEqual(mgr._session_id, "sess-xyz-123")

            st = mgr.tell_status(gid)
            self.assertEqual(st["status"], "active")
            self.assertEqual(st["totalLength"], "10000")
            self.assertEqual(st["completedLength"], "7500")
            self.assertEqual(st["numSeeders"], "5")
            self.assertEqual(st["bittorrent"]["info"]["name"], "Debian.iso")

    def test_v121_rtorrent_scgi_framing_and_status(self) -> None:
        import xmlrpc.client
        from unittest.mock import patch
        from aether_dl.torrent_engine import RtorrentSessionManager

        pkt = RtorrentSessionManager._encode_scgi_xmlrpc("system.client_version", ())
        colon = pkt.index(b":")
        hdr_len = int(pkt[:colon])
        hdr_bytes = pkt[colon + 1 : colon + 1 + hdr_len]
        self.assertEqual(pkt[colon + 1 + hdr_len : colon + 2 + hdr_len], b",")
        self.assertIn(b"SCGI\x001\x00", hdr_bytes)
        self.assertIn(b"CONTENT_LENGTH\x00", hdr_bytes)
        body = pkt[colon + 2 + hdr_len :]
        self.assertIn(b"<methodName>system.client_version</methodName>", body)

        xml_resp = xmlrpc.client.dumps(("0.10.0",), methodresponse=True).encode("utf-8")
        scgi_raw = b"Status: 200 OK\r\nContent-Type: text/xml\r\n\r\n" + xml_resp
        self.assertEqual(RtorrentSessionManager._parse_scgi_response(scgi_raw), "0.10.0")

        rt = RtorrentSessionManager()
        multicall_active = [
            ["Ubuntu.iso"],
            [20480],
            [10240],
            [512],
            [1024],
            [128],
            [7],
            [3],
            [1],
            [0],
            [""],
        ]
        with patch.object(rt, "_scgi_call", return_value=multicall_active):
            st = rt.tell_status("abcdef" * 6 + "abcd")
            self.assertEqual(st["status"], "active")
            self.assertEqual(st["totalLength"], "20480")
            self.assertEqual(st["completedLength"], "10240")
            self.assertEqual(st["numSeeders"], "3")
            self.assertEqual(st["bittorrent"]["info"]["name"], "Ubuntu.iso")

        with patch.object(rt, "_scgi_call", side_effect=xmlrpc.client.Fault(-501, "Could not find info-hash.")):
            self.assertEqual(rt.tell_status("0" * 40), {"status": "removed"})

    def test_v121_qbittorrent_status_and_pause_fallback(self) -> None:
        from unittest.mock import MagicMock, patch
        from aether_dl.torrent_engine import QBittorrentRpcManager

        qb = QBittorrentRpcManager()
        qb._base_url = "http://127.0.0.1:8089"

        r_info = MagicMock(status_code=200)
        r_info.json.return_value = [
            {
                "hash": "0123456789abcdef0123456789abcdef01234567",
                "name": "Fedora.iso",
                "state": "downloading",
                "total_size": 4096,
                "completed": 2048,
                "uploaded": 256,
                "dlspeed": 9000,
                "upspeed": 300,
                "num_leechs": 4,
                "num_seeds": 6,
            }
        ]
        r_404 = MagicMock(status_code=404)
        r_ok = MagicMock(status_code=200)
        with patch("httpx.Client") as client_cls:
            inst = client_cls.return_value.__enter__.return_value
            inst.get.return_value = r_info
            inst.post.side_effect = [r_404, r_ok]

            st = qb.tell_status("0123456789abcdef0123456789abcdef01234567")
            self.assertEqual(st["status"], "active")
            self.assertEqual(st["completedLength"], "2048")
            self.assertEqual(st["connections"], "10")

            qb.pause("0123456789abcdef0123456789abcdef01234567")
            self.assertEqual(inst.post.call_count, 2)
            self.assertTrue(inst.post.call_args_list[0][0][0].endswith("/api/v2/torrents/stop"))
            self.assertTrue(inst.post.call_args_list[1][0][0].endswith("/api/v2/torrents/pause"))

    def test_v121_about_modal_uses_actual_app_logo(self) -> None:
        app_js = (Path(__file__).resolve().parents[1] / "aether_dl" / "ui" / "app.js").read_text(encoding="utf-8")
        about_idx = app_js.index("function openAboutModal()")
        about_block = app_js[about_idx : about_idx + 1200]
        self.assertIn("assets/icons/128.png", about_block)
        self.assertNotIn("M24 4L41 14v20L24 44", about_block)
        self.assertNotIn("<strong>BitTorrent (aria2c)</strong>", about_block)

    @unittest.skipIf(sys.platform == "win32", "POSIX Homebrew/Nix .so & rtorrent discovery test")
    def test_v122_universal_prefix_and_binary_discovery(self) -> None:
        from unittest.mock import patch
        from aether_dl.torrent_engine import _find_binary, _search_prefixes, detect_system_libtorrent_libs

        with tempfile.TemporaryDirectory() as tmp:
            brew_dir = Path(tmp) / "brew"
            nix_dir = Path(tmp) / "nix"
            for d in (brew_dir / "bin", brew_dir / "lib", nix_dir / "lib" / "x86_64-linux-gnu"):
                d.mkdir(parents=True, exist_ok=True)
            fake_rt = brew_dir / "bin" / "rtorrent"
            fake_rt.write_text("#!/bin/sh\necho rtorrent 0.10.0\n", encoding="utf-8")
            fake_rt.chmod(0o755)
            (brew_dir / "lib" / "libtorrent-rasterbar.so.2.1").write_text("", encoding="utf-8")
            (nix_dir / "lib" / "x86_64-linux-gnu" / "libtorrent.so.24").write_text("", encoding="utf-8")

            with patch.dict(os.environ, {"HOMEBREW_PREFIX": str(brew_dir), "NIX_PROFILES": str(nix_dir)}):
                prefixes = _search_prefixes()
                self.assertIn(str(brew_dir), prefixes)
                self.assertIn(str(nix_dir), prefixes)

                with patch("shutil.which", return_value=None):
                    self.assertEqual(_find_binary("rtorrent"), str(fake_rt))

                with (
                    patch("aether_dl.torrent_engine._search_prefixes", return_value=[str(brew_dir), str(nix_dir)]),
                    patch("ctypes.util.find_library", return_value=None),
                ):
                    libs = detect_system_libtorrent_libs()
                    self.assertTrue(libs["rasterbar_so"])
                    self.assertTrue(libs["rakshasa_so"])

    def test_v122_libtorrent_v2_session_api_compat(self) -> None:
        import base64
        import sys
        import types
        from unittest.mock import MagicMock, patch
        from aether_dl.torrent_engine import LibtorrentSessionManager, _bencode_raw

        fake_lt2 = types.ModuleType("libtorrent")

        class _EncPolicy:
            pe_disabled = 2
            pe_enabled = 1
            pe_forced = 0

        class _TorrentFlags:
            paused = 1 << 5
            auto_managed = 1 << 6
            sequential_download = 1 << 11

        class _ATP:
            def __init__(self):
                self.ti = None
                self.save_path = ""
                self.flags = _TorrentFlags.paused | _TorrentFlags.auto_managed

        # Note: intentionally NO `paused` or `has_metadata` methods like libtorrent 2.1+
        fake_st = types.SimpleNamespace(
            error="",
            total_wanted=4096,
            total_wanted_done=2048,
            total_payload_upload=128,
            download_rate=8192,
            upload_rate=256,
            num_peers=6,
            num_seeds=2,
            flags=_TorrentFlags.auto_managed,
            is_finished=False,
            has_metadata=True,
            name="Ubuntu.iso",
        )
        fake_handle = types.SimpleNamespace(
            is_valid=lambda: True,
            status=lambda: fake_st,
            set_flags=MagicMock(),
            unset_flags=MagicMock(),
            pause=MagicMock(),
            resume=MagicMock(),
        )
        fake_ses = MagicMock()
        fake_ses.add_torrent.return_value = fake_handle

        fake_lt2.enc_policy = _EncPolicy  # type: ignore[attr-defined]
        fake_lt2.torrent_flags = _TorrentFlags  # type: ignore[attr-defined]
        fake_lt2.add_torrent_params = _ATP  # type: ignore[attr-defined]
        fake_lt2.session = MagicMock(return_value=fake_ses)  # type: ignore[attr-defined]
        fake_lt2.bdecode = MagicMock(return_value=b"decoded")  # type: ignore[attr-defined]
        fake_lt2.torrent_info = MagicMock(return_value="ti_obj")  # type: ignore[attr-defined]

        raw = _bencode_raw(
            {
                b"announce": b"http://127.0.0.1:9/ann",
                b"info": {b"name": b"Ubuntu.iso", b"piece length": 16384, b"pieces": b"0" * 20, b"length": 4096},
            }
        )
        with patch.dict(sys.modules, {"libtorrent": fake_lt2}):
            mgr = LibtorrentSessionManager()
            mgr.ensure_running(require_encryption=False)
            ses_settings = fake_lt2.session.call_args[0][0]
            self.assertEqual(ses_settings["out_enc_policy"], _EncPolicy.pe_enabled)

            gid = mgr.add_torrent_b64(base64.b64encode(raw).decode("ascii"), "/tmp", sequential=True)
            added_atp = fake_ses.add_torrent.call_args[0][0]
            self.assertIsInstance(added_atp, _ATP)
            self.assertFalse(added_atp.flags & _TorrentFlags.paused)
            fake_handle.set_flags.assert_called_once_with(_TorrentFlags.sequential_download)

            st = mgr.tell_status(gid)
            self.assertEqual(st["status"], "active")
            self.assertEqual(st["totalLength"], "4096")
            self.assertEqual(st["bittorrent"]["info"]["name"], "Ubuntu.iso")
            mgr.shutdown()

    def test_v123_announce_all_tiers_and_tracker_priority(self) -> None:
        import sys
        import types
        from unittest.mock import MagicMock, patch
        from aether_dl.torrent_engine import (
            DEFAULT_PUBLIC_TRACKERS,
            LibtorrentSessionManager,
            _bencode_raw,
            bdecode,
            inject_trackers_into_torrent,
            parse_torrent_bytes,
        )

        # 1. Blochy 90-tier public .torrent promotes DEFAULT_PUBLIC_TRACKERS near top while keeping SHA-1 hash
        stale = [f"udp://dead{i}.example.invalid:6969/announce" for i in range(90)]
        pub_raw = _bencode_raw(
            {
                b"announce": stale[0].encode("utf-8"),
                b"announce-list": [[t.encode("utf-8")] for t in stale],
                b"info": {b"name": b"Topaz.rar", b"piece length": 65536, b"pieces": b"\x04" * 20, b"length": 4096},
            }
        )
        orig_hash = parse_torrent_bytes(pub_raw)["info_hash"]
        injected = inject_trackers_into_torrent(pub_raw, ["udp://magnet.tracker:1337/announce"])
        self.assertEqual(parse_torrent_bytes(injected)["info_hash"], orig_hash)
        tiers = [tier[0].decode("utf-8") for tier in bdecode(injected)[b"announce-list"]]
        self.assertEqual(tiers[0], "udp://magnet.tracker:1337/announce")
        opentrackr_pos = tiers.index(DEFAULT_PUBLIC_TRACKERS[0])
        self.assertLess(opentrackr_pos, 10)

        # Private torrent must NEVER get public trackers injected
        priv_raw = _bencode_raw(
            {
                b"announce": b"https://private.site/ann",
                b"info": {b"name": b"Priv.bin", b"piece length": 65536, b"pieces": b"\x05" * 20, b"length": 4096, b"private": 1},
            }
        )
        priv_inj = inject_trackers_into_torrent(priv_raw)
        self.assertNotIn(DEFAULT_PUBLIC_TRACKERS[0].encode("utf-8"), priv_inj)

        # 2. LibtorrentSessionManager configures all-tiers, dual-stack, unbounded active slots & stall recovery
        fake_lt = types.ModuleType("libtorrent")
        fake_st = types.SimpleNamespace(
            error="",
            total_wanted=4096,
            total_wanted_done=0,
            total_payload_upload=0,
            download_rate=0,
            upload_rate=0,
            num_peers=0,
            num_seeds=0,
            paused=False,
            is_finished=False,
            has_metadata=True,
            name="Topaz.rar",
        )
        fake_handle = MagicMock()
        fake_handle.is_valid.return_value = True
        fake_handle.status.return_value = fake_st
        fake_ses = MagicMock()
        fake_ses.add_torrent.return_value = fake_handle
        fake_lt.session = MagicMock(return_value=fake_ses)  # type: ignore[attr-defined]
        fake_lt.parse_magnet_uri = MagicMock(return_value=MagicMock(trackers=[]))  # type: ignore[attr-defined]

        with patch.dict(sys.modules, {"libtorrent": fake_lt}):
            mgr = LibtorrentSessionManager()
            mgr.ensure_running(listen_port=6881, max_peers=55, enable_dht=True)
            cfg = fake_lt.session.call_args[0][0]
            self.assertEqual(cfg["listen_interfaces"], "0.0.0.0:6881,[::]:6881")
            self.assertTrue(cfg["announce_to_all_tiers"])
            self.assertTrue(cfg["announce_to_all_trackers"])
            self.assertEqual(cfg["active_downloads"], -1)
            self.assertEqual(cfg["active_seeds"], -1)
            self.assertEqual(cfg["active_limit"], -1)
            self.assertGreaterEqual(cfg["connections_limit"], 200)

            gid = mgr.add_magnet("magnet:?xt=urn:btih:3F6F34A672141729F9950964AF7B801019F2B687", "/tmp")
            fake_handle.set_max_connections.assert_called_with(55)
            # Simulate 25s stall with 0 peers -> tell_status should trigger force_reannounce & force_dht_announce
            mgr._meta_times[gid] = (0.0, 0.0)
            with patch("aether_dl.torrent_engine.time.monotonic", return_value=25.0):
                st = mgr.tell_status(gid)
            self.assertEqual(st["status"], "active")
            fake_handle.force_reannounce.assert_called_once()
            fake_handle.force_dht_announce.assert_called_once()
            mgr.shutdown()

    def test_v124_all_engines_fast_tier0_and_stall_reannounce(self) -> None:
        import base64
        from unittest.mock import MagicMock, patch
        from aether_dl.torrent_engine import (
            Aria2RpcManager,
            DEFAULT_PUBLIC_TRACKERS,
            QBittorrentRpcManager,
            RtorrentSessionManager,
            TransmissionRpcManager,
            _bencode_raw,
            bdecode,
            inject_trackers_into_torrent,
            parse_torrent_bytes,
        )

        # 1. Public .torrent with dead Tier-0 promotes DEFAULT_PUBLIC_TRACKERS[0] to b"announce" & tier 0 while keeping SHA-1 hash
        pub_raw = _bencode_raw(
            {
                b"announce": b"udp://dead.tier0.invalid:6969/announce",
                b"announce-list": [[b"udp://dead.tier0.invalid:6969/announce"], [b"udp://dead2.invalid:6969/announce"]],
                b"info": {b"name": b"Topaz.rar", b"piece length": 65536, b"pieces": b"\x07" * 20, b"length": 4096},
            }
        )
        orig_hash = parse_torrent_bytes(pub_raw)["info_hash"]
        pub_inj = inject_trackers_into_torrent(pub_raw)
        self.assertEqual(parse_torrent_bytes(pub_inj)["info_hash"], orig_hash)
        pub_root = bdecode(pub_inj)
        self.assertEqual(pub_root[b"announce"].decode("utf-8"), DEFAULT_PUBLIC_TRACKERS[0])
        self.assertEqual(pub_root[b"announce-list"][0][0].decode("utf-8"), DEFAULT_PUBLIC_TRACKERS[0])

        # Private .torrent keeps original announce & never injects public trackers
        priv_raw = _bencode_raw(
            {
                b"announce": b"https://private.tracker.local/ann",
                b"announce-list": [[b"https://private.tracker.local/ann"]],
                b"info": {b"name": b"Priv.iso", b"piece length": 65536, b"pieces": b"\x08" * 20, b"length": 4096, b"private": 1},
            }
        )
        priv_inj = inject_trackers_into_torrent(priv_raw)
        priv_root = bdecode(priv_inj)
        self.assertEqual(priv_root[b"announce"], b"https://private.tracker.local/ann")
        self.assertNotIn(DEFAULT_PUBLIC_TRACKERS[0].encode("utf-8"), priv_inj)

        # 2. Aria2RpcManager startup flags & private .torrent bt-tracker guard
        aria = Aria2RpcManager()
        aria_cmd: list[str] = []

        class _Proc:
            def poll(self):
                return None

        with (
            patch("shutil.which", return_value="/usr/bin/aria2c"),
            patch("subprocess.Popen", side_effect=lambda c, **_: (aria_cmd.extend(c), _Proc())[1]),
            patch("aether_dl.torrent_engine._ensure_aria2_dht_bootstrapped", return_value=True),
            patch.object(aria, "_call", return_value={"version": "1.37.0"}),
        ):
            aria.ensure_running()
            aria._proc = None
        for flag in ("--connect-timeout=4", "--bt-tracker-connect-timeout=4", "--dht-message-timeout=2", "--bt-request-peer-speed-limit=50M", "--max-concurrent-downloads=16"):
            self.assertIn(flag, aria_cmd)
        self.assertNotIn("--bt-tracker-interval=30", aria_cmd)

        # Verify binary v3 aria2-dht.dat writer produces 56B header + 56B/node
        import socket as _sock
        import struct as _st
        from aether_dl.torrent_engine import _write_aria2_dht_dat
        with tempfile.TemporaryDirectory() as dht_tmp:
            dht_out = Path(dht_tmp) / "aria2-dht.dat"
            n_list = [
                (b"\x11" * 20, _sock.inet_aton("1.2.3.4"), 6881),
                (b"\x22" * 20, _sock.inet_aton("5.6.7.8"), 25401),
            ]
            _write_aria2_dht_dat(dht_out, b"\xaa" * 20, n_list)
            raw_dat = dht_out.read_bytes()
            self.assertEqual(len(raw_dat), 56 + 56 * len(n_list))
            self.assertEqual(raw_dat[:8], b"\xa1\xa2\x02\x00\x00\x00\x00\x03")
            self.assertEqual(_st.unpack("!I", raw_dat[48:52])[0], len(n_list))
            self.assertEqual(raw_dat[56 + 8 : 56 + 14], _sock.inet_aton("1.2.3.4") + _st.pack("!H", 6881))
            self.assertEqual(raw_dat[56 + 32 : 56 + 52], b"\x11" * 20)

        with patch.object(aria, "_call", return_value="gid_priv") as call_mock:
            aria.add_torrent_b64(base64.b64encode(priv_raw).decode("ascii"), "/tmp")
            self.assertNotIn("bt-tracker", call_mock.call_args[0][1][2])

        # 3. Transmission, qBittorrent & rTorrent all trigger stall reannounce past 15s at 0 peers
        gid_hex = "a" * 40
        tr = TransmissionRpcManager()
        tr._meta_times[gid_hex] = (0.0, 0.0)
        stalled_tr_resp = {
            "torrents": [
                {
                    "hashString": gid_hex,
                    "name": "Topaz",
                    "status": 4,
                    "totalSize": 1000,
                    "sizeWhenDone": 1000,
                    "leftUntilDone": 1000,
                    "uploadedEver": 0,
                    "rateDownload": 0,
                    "rateUpload": 0,
                    "peersConnected": 0,
                    "peersSendingToUs": 0,
                    "error": 0,
                    "isFinished": False,
                }
            ]
        }
        with (
            patch("aether_dl.torrent_engine.time.monotonic", return_value=25.0),
            patch.object(tr, "_rpc_call", side_effect=[stalled_tr_resp, {}]) as tr_rpc,
        ):
            tr.tell_status(gid_hex)
            self.assertEqual(tr_rpc.call_count, 2)
            self.assertEqual(tr_rpc.call_args_list[1][0][0], "torrent-reannounce")

        qb = QBittorrentRpcManager()
        qb._base_url = "http://127.0.0.1:8089"
        qb._meta_times[gid_hex] = (0.0, 0.0)
        r_qb_info = MagicMock(status_code=200)
        r_qb_info.json.return_value = [
            {
                "hash": gid_hex,
                "name": "Topaz",
                "state": "stalledDL",
                "total_size": 1000,
                "completed": 0,
                "uploaded": 0,
                "dlspeed": 0,
                "upspeed": 0,
                "num_leechs": 0,
                "num_seeds": 0,
            }
        ]
        with (
            patch("aether_dl.torrent_engine.time.monotonic", return_value=25.0),
            patch("httpx.Client") as qb_client,
        ):
            qb_inst = qb_client.return_value.__enter__.return_value
            qb_inst.get.return_value = r_qb_info
            qb.tell_status(gid_hex)
            qb_inst.post.assert_called_once()
            self.assertTrue(qb_inst.post.call_args[0][0].endswith("/api/v2/torrents/reannounce"))

        rt = RtorrentSessionManager()
        rt._meta_times[gid_hex.upper()] = (0.0, 0.0)
        multicall_stalled = [["Topaz"], [1000], [0], [0], [0], [0], [0], [0], [1], [0], [""]]
        with (
            patch("aether_dl.torrent_engine.time.monotonic", return_value=25.0),
            patch.object(rt, "_scgi_call", side_effect=[multicall_stalled, 0]) as rt_scgi,
        ):
            rt.tell_status(gid_hex)
            self.assertEqual(rt_scgi.call_count, 2)
            self.assertEqual(rt_scgi.call_args_list[1][0][0], "d.tracker_announce")

    @unittest.skipIf(sys.platform == "win32", "Linux WebKitGTK/Flatpak detection test")
    def test_v125_capture_browser_detection_webkit_fixes_and_cdp_handoff(self) -> None:
        import base64
        import hashlib
        import inspect
        import json
        import socket
        import struct
        from unittest.mock import MagicMock, patch
        from aether_dl.web_capture import (
            CMP_AUTO_REJECT_JS,
            AetherCaptureWindow,
            ChromiumCaptureManager,
            _CdpWebSocket,
            _cookie_header_for_url,
            detect_capture_browsers,
            should_use_hidden_first,
        )

        # 1. Settings persistence & validation for capture_browser
        self.assertEqual(AppSettings().capture_browser, "auto")
        self.assertEqual(AppSettings.from_dict({"capture_browser": "chrome"}).capture_browser, "chrome")
        self.assertEqual(AppSettings.from_dict({"capture_browser": "bogus"}).capture_browser, "auto")

        # 2. detect_capture_browsers priority: native Brave + Flatpak Chrome -> prefers Chrome under auto, honors explicit webkit
        with (
            patch(
                "aether_dl.web_capture._find_browser_binary",
                side_effect=lambda names: "/usr/bin/brave-browser" if "brave-browser" in names else None,
            ),
            patch(
                "aether_dl.web_capture._find_flatpak_app",
                side_effect=lambda ids: "com.google.Chrome" if "com.google.Chrome" in ids else None,
            ),
        ):
            info_auto = detect_capture_browsers("auto")
            self.assertEqual(info_auto["best_browser"], "chrome")
            self.assertEqual(info_auto["active_browser"], "chrome")
            by_id = {b["id"]: b for b in info_auto["browsers"]}
            self.assertEqual(by_id["chrome"]["kind"], "flatpak")
            self.assertEqual(by_id["chrome"]["command"], ["flatpak", "run", "com.google.Chrome"])
            self.assertEqual(by_id["brave"]["kind"], "native")
            self.assertFalse(by_id["edge"]["available"])

            info_wk = detect_capture_browsers("webkit")
            self.assertEqual(info_wk["active_browser"], "webkit")

        # Falls back cleanly to webkit when no Chromium browser is installed
        with (
            patch("aether_dl.web_capture._find_browser_binary", return_value=None),
            patch("aether_dl.web_capture._find_flatpak_app", return_value=None),
        ):
            info_none = detect_capture_browsers("chrome")
            self.assertEqual(info_none["best_browser"], "webkit")
            self.assertEqual(info_none["active_browser"], "webkit")

        # 3. WebKitGTK hardening checks: no Chrome UA spoofing, Turnstile-aware CMP script, background-first Flow Assistant
        init_src = inspect.getsource(AetherCaptureWindow.__init__)
        self.assertNotIn("set_user_agent(", init_src)
        self.assertIn("challenges.cloudflare.com", CMP_AUTO_REJECT_JS)
        self.assertIn("cf-turnstile", CMP_AUTO_REJECT_JS)
        self.assertTrue(should_use_hidden_first("https://rapidgator.net/file/12345/archive.rar"))

        # 4. Cookie matcher filters domain/path/secure/expiry accurately
        cookies = [
            {"domain": ".rapidgator.net", "path": "/", "name": "cf_clearance", "value": "tok1", "secure": True, "expires": time.time() + 3600},
            {"domain": ".rapidgator.net", "path": "/admin", "name": "wrong_path", "value": "x", "secure": False, "expires": 0},
            {"domain": ".other.com", "path": "/", "name": "other", "value": "y", "secure": False, "expires": 0},
            {"domain": ".rapidgator.net", "path": "/", "name": "expired", "value": "z", "secure": False, "expires": 1000},
        ]
        hdr = _cookie_header_for_url(cookies, "https://dl.rapidgator.net/download/file.bin")
        self.assertEqual(hdr, "cf_clearance=tok1")
        self.assertEqual(_cookie_header_for_url(cookies, "http://dl.rapidgator.net/download/file.bin"), "")

        # 5. Pure-Python _CdpWebSocket frame encoding, ping/pong, call() & event dispatch over local socket
        srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv_sock.bind(("127.0.0.1", 0))
        srv_sock.listen(1)
        ws_port = srv_sock.getsockname()[1]
        events_seen: list[tuple[str, dict]] = []

        def _server_ws_send(conn, opcode: int, data: bytes) -> None:
            hdr = bytearray([0x80 | opcode])
            n = len(data)
            if n < 126:
                hdr.append(n)
            else:
                hdr.append(126)
                hdr.extend(struct.pack("!H", n))
            conn.sendall(bytes(hdr) + data)

        def _server_ws_recv(conn):
            def exact(n):
                b = b""
                while len(b) < n:
                    c = conn.recv(n - len(b))
                    if not c:
                        return b
                    b += c
                return b
            b1, b2 = exact(2)
            plen = b2 & 0x7F
            if plen == 126:
                plen = struct.unpack("!H", exact(2))[0]
            mask = exact(4)
            pl = bytes(b ^ mask[i % 4] for i, b in enumerate(exact(plen)))
            return (b1 & 0x0F), pl

        def _ws_srv_thread():
            conn, _ = srv_sock.accept()
            buf = b""
            while b"\r\n\r\n" not in buf:
                buf += conn.recv(4096)
            key = ""
            for line in buf.decode().splitlines():
                if line.lower().startswith("sec-websocket-key:"):
                    key = line.split(":", 1)[1].strip()
            acc = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
            conn.sendall(f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n".encode())
            _op, req_pl = _server_ws_recv(conn)
            req_obj = json.loads(req_pl.decode())
            # Send ping, expect pong, then push event and reply
            _server_ws_send(conn, 0x9, b"hi")
            pop, ppl = _server_ws_recv(conn)
            assert pop == 0xA and ppl == b"hi"
            _server_ws_send(conn, 0x1, json.dumps({"method": "Browser.testEvent", "params": {"ok": 1}}).encode())
            _server_ws_send(conn, 0x1, json.dumps({"id": req_obj["id"], "result": {"pong": True}}).encode())
            time.sleep(0.05)
            conn.close()
            srv_sock.close()

        t_ws = threading.Thread(target=_ws_srv_thread, daemon=True)
        t_ws.start()
        ws = _CdpWebSocket(
            f"ws://127.0.0.1:{ws_port}/devtools/browser/test",
            on_event=lambda m, p: events_seen.append((m, p)),
            timeout=3.0,
        )
        res = ws.call("Browser.getVersion", {}, timeout=3.0)
        ws.close()
        t_ws.join(timeout=2.0)
        self.assertEqual(res, {"pong": True})
        self.assertEqual(events_seen, [("Browser.testEvent", {"ok": 1})])

        # 6. ChromiumCaptureManager HTTP handoff + browser-stream completion + EXDEV fallback
        dummy_bridge = MagicMock()
        dummy_bridge.settings.auto_extract = False
        cmgr = ChromiumCaptureManager(dummy_bridge)
        fake_ws = MagicMock()
        fake_ws._closed = False
        fake_ws.call.return_value = {"cookies": [{"domain": "example.com", "path": "/", "name": "sid", "value": "abc", "secure": False, "expires": 0}]}
        cmgr._ws = fake_ws

        with tempfile.TemporaryDirectory() as stg_tmp:
            dummy_bridge.settings.download_dir = stg_tmp
            staged_http = Path(stg_tmp) / "g_http"
            staged_http.write_bytes(b"tmp")
            cmgr._live_downloads["g_http"] = {
                "id": "g_http",
                "orig_url": "https://example.com/page",
                "save_dir": Path(stg_tmp),
                "grabbed_id": "gb1",
                "replace_download_id": "",
                "referer": "https://example.com/page",
                "final_url": "https://example.com/app.zip",
                "filename": "app.zip",
                "mime": "",
                "total_bytes": 1000,
                "bytes_received": 0,
                "last_bytes": 0,
                "last_tick": time.monotonic(),
                "speed_window": [],
                "part_path": staged_http,
                "target_path": Path(stg_tmp) / "app.zip",
                "handoff_mode": "probing",
                "finished_early": False,
                "early_file_path": None,
                "cancelled": False,
                "dl_item": None,
            }
            with patch(
                "aether_dl.web_capture.probe_http",
                return_value={"status_code": 200, "is_html": False, "supports_range": True, "content_length": 1000, "resolved_url": "https://example.com/app.zip", "filename": "app.zip"},
            ):
                cmgr._handle_download_begin(cmgr._live_downloads["g_http"])
            dummy_bridge.downloader.enqueue_items.assert_called_once()
            enq = dummy_bridge.downloader.enqueue_items.call_args[0][0][0]
            self.assertEqual(enq.engine, "http")
            self.assertEqual(enq.extra_headers.get("Cookie"), "sid=abc")
            fake_ws.call.assert_any_call("Browser.cancelDownload", {"guid": "g_http"}, timeout=2.0)

        # Verify DownloadManager.finish_webkit_download falls back to shutil.move when os.replace raises EXDEV
        with tempfile.TemporaryDirectory() as mv_tmp:
            p_src = Path(mv_tmp) / "src.part"
            p_dst = Path(mv_tmp) / "final.bin"
            p_src.write_bytes(b"PAYLOAD123")
            db_mv = Database(Path(mv_tmp) / "t.db")
            dm = DownloadManager(db_mv, AppSettings(download_dir=mv_tmp))
            try:
                it = DownloadItem(url="https://x/f", resolved_url="https://x/f", filename="final.bin", save_dir=mv_tmp, engine="webkit", status="downloading")
                reg = dm.register_webkit_download(it, lambda: None)
                with patch("os.replace", side_effect=OSError(18, "Invalid cross-device link")):
                    dm.finish_webkit_download(reg.id, p_src, p_dst)
                self.assertEqual(p_dst.read_bytes(), b"PAYLOAD123")
                self.assertEqual(dm.get_snapshot()["downloads"][0]["status"], "completed")
            finally:
                dm.shutdown()
                db_mv.close()

    def test_v125_single_use_browser_stream_handoff_and_audit_fixes(self) -> None:
        import threading
        from unittest.mock import MagicMock, patch
        from aether_dl.bridge import Bridge
        from aether_dl.downloader import _PermanentHttpError
        from aether_dl.models import GrabbedItem
        from aether_dl.quotas import host_key_from_url
        from aether_dl.web_capture import (
            ChromiumCaptureManager,
            should_handoff_to_http,
            should_keep_browser_stream,
        )

        # 1. Auto-open verification disabled by default & Rapidgator quota host recognized
        self.assertFalse(AppSettings().auto_open_capture)
        self.assertEqual(host_key_from_url("https://rapidgator.net/file/123/RJ01066593.zip"), "rapidgator")
        self.assertEqual(host_key_from_url("https://rg.to/file/abc"), "rapidgator")

        # 2. Single-use/strict-TLS hosts stay in browser stream; Debrid/resumable hosts hand off cleanly
        self.assertTrue(
            should_keep_browser_stream(
                "https://rapidgator.net/file/123/RJ01066593.zip",
                "https://pr123.rapidgator.net/download?key=abc",
            )
        )
        self.assertFalse(
            should_keep_browser_stream(
                "https://rapidgator.net/file/123/RJ01066593.zip",
                "https://123.download.real-debrid.com/d/XYZ/RJ01066593.zip",
            )
        )
        self.assertFalse(
            should_keep_browser_stream(
                "https://github.com/user/repo/releases/download/v1.0/app.tar.gz",
                "https://objects.githubusercontent.com/app.tar.gz",
            )
        )

        # Non-resumable HTTP 200 downloads stay in browser stream instead of burning 1-time tokens
        self.assertFalse(
            should_handoff_to_http(
                {"status_code": 200, "is_html": False, "supports_range": False, "content_length": 222_000_000}
            )
        )
        self.assertTrue(
            should_handoff_to_http(
                {"status_code": 200, "is_html": False, "supports_range": True, "content_length": 222_000_000}
            )
        )

        # 3. ChromiumCaptureManager on Rapidgator never calls probe_http or cancelDownload and promotes cleanly
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "rg.db")
            try:
                settings = AppSettings(download_dir=tmp, notifications=False, auto_extract=False)
                dm = DownloadManager(db, settings)
                bridge = MagicMock()
                bridge.settings = settings
                bridge.downloader = dm
                cmgr = ChromiumCaptureManager(bridge)
                fake_ws = MagicMock()
                fake_ws._closed = False
                fake_ws.call.return_value = {"cookies": []}
                cmgr._ws = fake_ws

                staged_rg = Path(tmp) / "g_rg"
                cap_state = {
                    "id": "g_rg",
                    "orig_url": "https://rapidgator.net/file/123/RJ01066593.zip",
                    "save_dir": Path(tmp),
                    "grabbed_id": "gb_rg",
                    "replace_download_id": "",
                    "referer": "https://rapidgator.net/file/123/RJ01066593.zip",
                    "final_url": "https://pr1.rapidgator.net/download/RJ01066593.zip?token=once",
                    "filename": "RJ01066593.zip",
                    "mime": "",
                    "total_bytes": 11,
                    "bytes_received": 0,
                    "last_bytes": 0,
                    "last_tick": time.monotonic(),
                    "speed_window": [],
                    "part_path": staged_rg,
                    "target_path": Path(tmp) / "RJ01066593.zip",
                    "handoff_mode": "probing",
                    "finished_early": False,
                    "promoted": False,
                    "early_file_path": None,
                    "cancelled": False,
                    "dl_item": None,
                }
                cmgr._live_downloads["g_rg"] = cap_state
                with patch("aether_dl.web_capture.probe_http") as probe_mock:
                    cmgr._handle_download_begin(cap_state)
                probe_mock.assert_not_called()
                for c in fake_ws.call.call_args_list:
                    self.assertNotEqual(c[0][0], "Browser.cancelDownload")
                snap = dm.get_snapshot()["downloads"]
                self.assertEqual(len(snap), 1)
                self.assertEqual(snap[0]["package_name"], "Rapidgator")
                self.assertEqual(snap[0]["engine"], "webkit")
                self.assertEqual(snap[0]["status"], "downloading")

                # Complete via CDP event without blocking _on_cdp_event thread
                staged_rg.write_bytes(b"RG_PAYLOAD!")
                cmgr._on_cdp_event(
                    "Browser.downloadProgress",
                    {"guid": "g_rg", "state": "completed", "receivedBytes": 11, "totalBytes": 11, "filePath": str(staged_rg)},
                )
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline:
                    row = dm.get_snapshot()["downloads"][0]
                    if row["status"] == "completed":
                        break
                    time.sleep(0.05)
                row = dm.get_snapshot()["downloads"][0]
                self.assertEqual(row["status"], "completed")
                self.assertEqual((Path(tmp) / "RJ01066593.zip").read_bytes(), b"RG_PAYLOAD!")

                # Paused webkit stream is NOT blindly re-queued by start_all()
                dm.pause_all()  # no-op on completed, so verify direct paused webkit item
                paused_wk = DownloadItem(
                    url="https://rapidgator.net/file/999",
                    resolved_url="https://pr1.rapidgator.net/expired",
                    filename="expired.zip",
                    save_dir=tmp,
                    engine="webkit",
                    status="paused",
                )
                with dm._lock:
                    dm._items[paused_wk.id] = paused_wk
                dm.start_all()
                self.assertEqual(dm._items[paused_wk.id].status, "paused")

                # HTTP 404 fails immediately without sleeping/retrying 3 times
                with patch.object(dm, "_sleep_interruptible") as sleep_mock:
                    with self.assertRaises(_PermanentHttpError):
                        dm._run_single_stream_http(
                            paused_wk.id,
                            f"http://127.0.0.1:{self.port}/does_not_exist_404.bin",
                            {},
                            Path(tmp) / "nope.part",
                            False,
                            threading.Event(),
                            threading.Event(),
                            lambda: False,
                        )
                    sleep_mock.assert_not_called()
                dm.shutdown()
            finally:
                db.close()

        # 4. Bridge grab_links_from_text with auto_open_capture=False does NOT auto-open capture popup
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "br.db")
            win = MagicMock()
            win.capture_manager.is_window_open.return_value = False
            cfg = AppSettings(download_dir=tmp, notifications=False)
            dm = DownloadManager(db, cfg)
            br = Bridge(win, db, dm, cfg)
            try:
                gate_item = GrabbedItem(
                    url="https://rapidgator.net/file/123",
                    filename="RJ.zip",
                    status="error",
                    can_open_browser=True,
                    error="Blocked by Cloudflare",
                )
                with (
                    patch("aether_dl.bridge.analyze_url", return_value=[gate_item]),
                    patch("aether_dl.bridge.GLib.idle_add", side_effect=lambda fn, *a: fn(*a)),
                ):
                    br.grab_links_from_text("https://rapidgator.net/file/123", source="manual", instant=False)
                    time.sleep(0.15)
                self.assertFalse(win.capture_manager.open_url.called)
            finally:
                dm.shutdown()
                db.close()

    def test_v127_preintercept_native_handoff_and_virgin_single_use(self) -> None:
        import http.server
        import threading
        from aether_dl.web_capture import _guess_preintercept_filename, is_preintercept_download_url

        orig_rg = "https://rapidgator.net/file/123456/RJ01066593.zip.html"
        # 1. Landing/CAPTCHA/auth/POST URLs must NEVER be pre-intercepted
        for skip_url, kw in [
            (orig_rg, {}),
            ("https://rapidgator.net/download/captcha", {}),
            ("https://rapidgator.net/download/index", {}),
            ("https://challenges.cloudflare.com/cdn-cgi/challenge-platform/h/b", {}),
            ("https://rapidgator.net/download/captcha", {"method": "POST"}),
            ("https://popads.net/ad.html", {}),
        ]:
            self.assertFalse(is_preintercept_download_url(skip_url, orig_rg, **kw), skip_url)

        # 2. Final CDN/token/redirect download URLs MUST be pre-intercepted before Chrome touches the network
        for hit_url, orig_ref, kw in [
            ("https://pr1234.rapidgator.net/download/RJ01066593.zip?key=abc", orig_rg, {}),
            ("https://pr1234.rapidgator.net/d/opaque123", orig_rg, {"is_redirect": True}),
            ("https://storage2.workupload.com/download/abcd", "https://workupload.com/file/xyz", {}),
            ("https://d1.usersdrive.com/files/archive.rar", "https://usersdrive.com/xyz.html", {}),
            ("https://rapidgator.net/cdn_once_token/987", orig_rg, {"is_redirect": True}),
        ]:
            self.assertTrue(is_preintercept_download_url(hit_url, orig_ref, **kw), hit_url)

        self.assertEqual(_guess_preintercept_filename("https://pr1.rapidgator.net/d/opaque", orig_rg), "RJ01066593.zip")
        self.assertEqual(_guess_preintercept_filename("https://pr1.rapidgator.net/d/foo.rar?k=1", orig_rg), "foo.rar")

        # 3. Native _download_http sends ZERO HEAD requests on Rapidgator single-connection host & renames from Content-Disposition
        payload = b"NATIVE_RAPIDGATOR_ONCE_OK_" * 2048
        counts = {"head": 0, "get": 0}
        clk = threading.Lock()

        class _StrictServer(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args): pass

            def do_HEAD(self):
                with clk:
                    counts["head"] += 1
                self.send_response(404)
                self.end_headers()

            def do_GET(self):
                with clk:
                    counts["get"] += 1
                    hit = counts["get"]
                if hit > 1:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Disposition", 'attachment; filename="RJ01066593.zip"')
                self.send_header("Accept-Ranges", "none")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _StrictServer)
        s_port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "native.db")
            dm = DownloadManager(db, AppSettings(download_dir=tmp, notifications=False, auto_extract=False))
            try:
                it = DownloadItem(
                    url=orig_rg,
                    resolved_url=f"http://127.0.0.1:{s_port}/opaque/123456",
                    filename="capture_download",
                    package_name="Rapidgator",
                    save_dir=tmp,
                    engine="http",
                    quality_label="Captured",
                    host_key="rapidgator",
                    supports_range=False,
                    auto_extract=False,
                    extra_headers={"User-Agent": "TestUA"},
                )
                dm.enqueue_items([it])
                deadline = time.monotonic() + 5.0
                row = None
                while time.monotonic() < deadline:
                    row = dm.get_snapshot()["downloads"][0]
                    if row["status"] in ("completed", "failed"):
                        break
                    time.sleep(0.05)
                assert row is not None
                self.assertEqual(row["status"], "completed")
                self.assertEqual(row["filename"], "RJ01066593.zip")
                self.assertEqual(counts, {"head": 0, "get": 1})
                self.assertEqual((Path(tmp) / "RJ01066593.zip").read_bytes(), payload)
            finally:
                dm.shutdown()
                db.close()
                srv.shutdown()
                srv.server_close()

    def test_v128_universal_filehoster_preintercept_and_zero_head(self) -> None:
        import http.server
        import threading
        from unittest.mock import MagicMock, patch
        from aether_dl.web_capture import (
            ChromiumCaptureManager,
            _guess_preintercept_filename,
            is_preintercept_download_url,
        )

        # 1. Previously-missed filehoster patterns & generic CDNs now pre-intercept before TCP/TLS
        hits = [
            ("https://workupload.com/download/abc123", "https://workupload.com/file/abc123", {}),
            ("https://buzzheavier.com/abc123/download", "https://buzzheavier.com/abc123", {}),
            ("https://pixeldrain.com/api/file/abc123?download", "https://pixeldrain.com/u/abc123", {}),
            ("https://fs12.fikper-cdn.net/dl/xyz123", "https://fikper.com/xyz123/file.zip.html", {}),
            ("https://pub-12345.r2.dev/abc123?response-content-disposition=attachment", "https://vikingfile.com/f/abc123", {}),
            ("https://g4.hitfile.net/download/redirect/xyz", "https://hitfile.net/xyz", {}),
            ("https://cdn2.unknown-cdn.net/d/opaque99", "https://newhost.example/f/99", {}),
            ("https://server2.uploady.io/d/opaque", "https://uploady.io/opaque", {}),
        ]
        for url, orig, kw in hits:
            self.assertTrue(is_preintercept_download_url(url, orig, **kw), url)

        # 2. Regression guards: HTML countdown/alias/mobile/auth redirects must NEVER pre-intercept
        skips = [
            ("https://rapidgator.net/file/123/RJ.zip", "https://rg.to/file/123/RJ.zip", {"is_redirect": True}),
            ("https://turbobit.net/download/free/abc123", "https://turbobit.net/abc123.html", {}),
            ("https://hitfile.net/download/started/abc123", "https://hitfile.net/abc123", {}),
            ("https://m.rapidgator.net/file/123", "https://rapidgator.net/file/123", {}),
            (
                "https://rapidgator.net/download/index",
                "https://rapidgator.net/file/123",
                {"is_redirect": True, "redirect_from_method": "POST", "redirect_from_url": "https://rapidgator.net/download/captcha"},
            ),
            (
                "https://other.examplehost.com/dashboard",
                "https://examplehost.com/file/123",
                {"is_redirect": True, "redirect_from_method": "POST", "redirect_from_url": "https://examplehost.com/login"},
            ),
        ]
        for url, orig, kw in skips:
            self.assertFalse(is_preintercept_download_url(url, orig, **kw), url)

        # 3. POST -> 302 to an opaque external CDN tracked via Fetch.requestPaused
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "post_redir.db")
            dm = DownloadManager(db, AppSettings(download_dir=tmp, notifications=False))
            bridge = MagicMock()
            bridge.settings = AppSettings(download_dir=tmp, notifications=False)
            bridge.downloader = dm
            cmgr = ChromiumCaptureManager(bridge)
            fake_ws = MagicMock()
            fake_ws._closed = False
            cmgr._ws = fake_ws
            cmgr._context = {"orig_url": "https://newhost.example/f/99", "save_dir": tmp, "grabbed_id": "gb99", "replace_download_id": ""}
            cmgr._current_url = "https://newhost.example/f/99"
            try:
                with patch.object(cmgr, "_handle_preintercept_download") as handle_mock:
                    cmgr._on_cdp_event(
                        "Fetch.requestPaused",
                        {"requestId": "r1", "request": {"url": "https://newhost.example/f/99", "method": "POST", "headers": {}}},
                    )
                    fake_ws.send.assert_called_with("Fetch.continueRequest", {"requestId": "r1"})
                    handle_mock.assert_not_called()

                    cmgr._on_cdp_event(
                        "Fetch.requestPaused",
                        {
                            "requestId": "r2",
                            "redirectedRequestId": "r1",
                            "request": {"url": "https://opaque-storage.net/f8a92b7c", "method": "GET", "headers": {"Referer": "https://newhost.example/f/99"}},
                        },
                    )
                    deadline = time.monotonic() + 2.0
                    while time.monotonic() < deadline and not handle_mock.called:
                        time.sleep(0.02)
                    fake_ws.send.assert_called_with("Fetch.failRequest", {"requestId": "r2", "errorReason": "Aborted"})
                    handle_mock.assert_called_once()
                    self.assertEqual(handle_mock.call_args[0][0], "https://opaque-storage.net/f8a92b7c")
            finally:
                dm.shutdown()
                db.close()

        # 4. Improved filename guessing (query disposition + skip hostname fallback)
        self.assertEqual(
            _guess_preintercept_filename(
                "https://pub-12345.r2.dev/opaque123?response-content-disposition=attachment%3B%20filename%3D%22GameArchive.zip%22",
                "https://vikingfile.com/f/opaque123",
            ),
            "GameArchive.zip",
        )
        self.assertEqual(
            _guess_preintercept_filename("https://buzzheavier.com/abc123/download", "https://buzzheavier.com/abc123"),
            "abc123",
        )

        # 5. Unlisted single-use host Captured transfer gets ZERO HEAD requests and renames from Content-Disposition
        payload = b"UNLISTED_SINGLE_USE_OK_" * 1500
        counts = {"head": 0, "get": 0}
        clk = threading.Lock()

        class _UnlistedStrictServer(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args): pass

            def do_HEAD(self):
                with clk:
                    counts["head"] += 1
                self.send_response(404)
                self.end_headers()

            def do_GET(self):
                with clk:
                    counts["get"] += 1
                    hit = counts["get"]
                if hit > 1:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Disposition", 'attachment; filename="UnlistedRelease.rar"')
                self.send_header("Accept-Ranges", "none")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _UnlistedStrictServer)
        s_port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "unlisted.db")
            dm = DownloadManager(db, AppSettings(download_dir=tmp, notifications=False, auto_extract=False))
            try:
                it = DownloadItem(
                    url="https://brandnew-unlisted-host.example/f/1",
                    resolved_url=f"http://127.0.0.1:{s_port}/dl/once_only",
                    filename="capture_download",
                    package_name="Unlisted",
                    save_dir=tmp,
                    engine="http",
                    quality_label="Captured",
                    host_key="brandnew-unlisted-host",
                    supports_range=False,
                    auto_extract=False,
                    extra_headers={"User-Agent": "TestUA"},
                )
                dm.enqueue_items([it])
                deadline = time.monotonic() + 5.0
                row = None
                while time.monotonic() < deadline:
                    row = dm.get_snapshot()["downloads"][0]
                    if row["status"] in ("completed", "failed"):
                        break
                    time.sleep(0.05)
                assert row is not None
                self.assertEqual(row["status"], "completed")
                self.assertEqual(row["filename"], "UnlistedRelease.rar")
                self.assertEqual(counts, {"head": 0, "get": 1})
                self.assertEqual((Path(tmp) / "UnlistedRelease.rar").read_bytes(), payload)
            finally:
                dm.shutdown()
                db.close()
                srv.shutdown()
                srv.server_close()

    def test_v129_nonblocking_clipboard_capture_and_bugfixes(self) -> None:
        import http.server
        import inspect
        import threading
        from unittest.mock import MagicMock, patch
        from aether_dl.cookies import CookieResult
        from aether_dl.models import GrabbedItem
        from aether_dl.torrent_engine import Aria2RpcManager
        from aether_dl.web_capture import CaptureSessionManager

        # 1. grab_links_from_text NEVER blocks caller even when prepare_cookies() takes 0.4s, and emits 1 warning toast per batch
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "clip.db")
            win = MagicMock()
            win.settings = AppSettings(download_dir=tmp, notifications=False, cookies_browser="chrome")
            cfg = win.settings
            dm = DownloadManager(db, cfg)
            br = Bridge(win, db, dm, cfg)
            toast_ev = threading.Event()
            toasts: list[tuple[str, dict]] = []

            def _capture_toast(name: str, payload: dict) -> None:
                if name == "toast" and payload.get("title") == "Cookies unavailable":
                    toasts.append((name, payload))
                    toast_ev.set()

            br.emit_event = _capture_toast  # type: ignore[method-assign]

            def _slow_prepare(*_a, **_kw) -> CookieResult:
                time.sleep(0.4)
                return CookieResult(False, message="Keyring locked", source="chrome")

            g1 = GrabbedItem(url="https://example.com/a.bin", filename="a.bin", engine="http", status="ready")
            g2 = GrabbedItem(url="https://example.com/b.bin", filename="b.bin", engine="http", status="ready")
            try:
                with (
                    patch("aether_dl.bridge.prepare_cookies", side_effect=_slow_prepare) as ck_mock,
                    patch("aether_dl.bridge.analyze_url", side_effect=[[g1], [g2]]),
                ):
                    t0 = time.monotonic()
                    cnt = br.grab_links_from_text(
                        "https://example.com/a.bin\nhttps://example.com/b.bin",
                        source="clipboard",
                    )
                    elapsed = time.monotonic() - t0
                    self.assertEqual(cnt, 2)
                    self.assertLess(elapsed, 0.15)
                    self.assertTrue(toast_ev.wait(timeout=2.0))
                    deadline = time.monotonic() + 2.0
                    while time.monotonic() < deadline and br._analyzing_count > 0:
                        time.sleep(0.02)
                    self.assertEqual(ck_mock.call_count, 1)
                    self.assertEqual(len(toasts), 1)
            finally:
                br.shutdown()
                dm.shutdown()
                db.close()

        # 2. update_settings keeps window.settings in sync & download_redownload preserves media options + resets single-use URL
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "settings_redl.db")
            win = MagicMock()
            win.settings = AppSettings(download_dir=tmp, notifications=False)
            cfg = win.settings
            dm = DownloadManager(db, cfg)
            br = Bridge(win, db, dm, cfg)
            try:
                br._execute_action("update_settings", {"auto_start_direct": True, "max_concurrent": 5})
                self.assertTrue(win.settings.auto_start_direct)
                self.assertEqual(win.settings.max_concurrent, 5)

                yt_item = DownloadItem(
                    url="https://youtube.com/watch?v=dQw4w9WgXcQ",
                    resolved_url="https://youtube.com/watch?v=dQw4w9WgXcQ",
                    filename="video.mkv",
                    save_dir=tmp,
                    engine="ytdlp",
                    format_id="1080p",
                    quality_label="1080p HD • VP9",
                    category="video",
                    bitrate_kbps=320,
                    container="mkv",
                    codec="vp9",
                    ydl_format_spec="bv[height<=1080]+ba/b",
                    status="completed",
                )
                rg_item = DownloadItem(
                    url="https://rapidgator.net/file/12345/demo.zip",
                    resolved_url="https://pr1.rapidgator.net/download/stale_once_token",
                    filename="demo.zip",
                    save_dir=tmp,
                    engine="http",
                    status="failed",
                )
                with dm._lock:
                    dm._items[yt_item.id] = yt_item
                    dm._items[rg_item.id] = rg_item

                with patch.object(dm, "enqueue_items", side_effect=lambda items: None) as enq:
                    res_yt = br._execute_action("download_redownload", {"id": yt_item.id})
                    res_rg = br._execute_action("download_redownload", {"id": rg_item.id})
                    self.assertTrue(res_yt["id"])
                    self.assertTrue(res_rg["id"])
                    re_yt = enq.call_args_list[0][0][0][0]
                    re_rg = enq.call_args_list[1][0][0][0]
                    self.assertEqual(re_yt.container, "mkv")
                    self.assertEqual(re_yt.codec, "vp9")
                    self.assertEqual(re_yt.bitrate_kbps, 320)
                    self.assertEqual(re_yt.ydl_format_spec, "bv[height<=1080]+ba/b")
                    self.assertEqual(re_rg.resolved_url, "https://rapidgator.net/file/12345/demo.zip")
            finally:
                br.shutdown()
                dm.shutdown()
                db.close()

        # 3. CaptureSessionManager.open_url() launches Chromium off-thread and reports is_window_open() immediately
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "cap_async.db")
            dm = DownloadManager(db, AppSettings(download_dir=tmp, notifications=False))
            bridge = MagicMock()
            bridge.settings = AppSettings(download_dir=tmp, notifications=False, capture_browser="chrome")
            mgr = CaptureSessionManager(MagicMock(), bridge)
            started = threading.Event()
            release = threading.Event()
            finished = threading.Event()

            def _slow_chrom_open(*_a, **_kw) -> None:
                started.set()
                release.wait(timeout=2.0)
                finished.set()

            try:
                fake_spec = {"id": "chrome", "short_name": "Chrome", "available": True, "command": ["google-chrome"]}
                with (
                    patch.object(mgr, "_active_chromium_spec", return_value=fake_spec),
                    patch.object(mgr._chromium, "open_url", side_effect=_slow_chrom_open),
                ):
                    t0 = time.monotonic()
                    mgr.open_url("https://rapidgator.net/file/123/test.zip", save_dir=tmp)
                    self.assertLess(time.monotonic() - t0, 0.15)
                    self.assertTrue(mgr.is_window_open())
                    self.assertTrue(started.wait(timeout=1.5))
                    release.set()
                    self.assertTrue(finished.wait(timeout=1.5))
                    deadline = time.monotonic() + 1.0
                    while time.monotonic() < deadline and mgr._chromium_launching:
                        time.sleep(0.01)
                    self.assertFalse(mgr._chromium_launching)
            finally:
                dm.shutdown()
                db.close()

        # 4. Single-stream HTTP Content-Disposition rename updates .aetherpart filename (no orphaned capture_download.aetherpart)
        payload = b"CLEAN_PART_RENAME_" * 1024

        class _CdRenameServer(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args): pass

            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Disposition", 'attachment; filename="RenamedFinal.bin"')
                self.send_header("Accept-Ranges", "none")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _CdRenameServer)
        s_port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "part_rename.db")
            dm = DownloadManager(db, AppSettings(download_dir=tmp, notifications=False, auto_extract=False))
            try:
                it = DownloadItem(
                    url="https://rapidgator.net/file/777/initial_guess",
                    resolved_url=f"http://127.0.0.1:{s_port}/dl/once",
                    filename="initial_guess",
                    save_dir=tmp,
                    engine="http",
                    quality_label="Captured",
                    host_key="rapidgator",
                    supports_range=False,
                    auto_extract=False,
                    extra_headers={"User-Agent": "TestUA"},
                )
                dm.enqueue_items([it])
                deadline = time.monotonic() + 5.0
                row = None
                while time.monotonic() < deadline:
                    row = dm.get_snapshot()["downloads"][0]
                    if row["status"] in ("completed", "failed"):
                        break
                    time.sleep(0.05)
                assert row is not None
                self.assertEqual(row["status"], "completed", row.get("error"))
                self.assertEqual(row["filename"], "RenamedFinal.bin")
                self.assertTrue((Path(tmp) / "RenamedFinal.bin").exists())
                self.assertFalse((Path(tmp) / "initial_guess.aetherpart").exists())
                self.assertFalse((Path(tmp) / "RenamedFinal.bin.aetherpart").exists())
            finally:
                dm.shutdown()
                db.close()
                srv.shutdown()
                srv.server_close()

        # 5. Aria2RpcManager sets --stop-with-process so aria2c never leaks on parent crash
        self.assertIn("--stop-with-process=", inspect.getsource(Aria2RpcManager.ensure_running))

    def test_v1210_debrid_providers_torbox_polling_mirror_sort_and_chunks(self) -> None:
        from unittest.mock import MagicMock, patch
        from aether_dl.debrid import test_account, unrestrict_link
        from aether_dl.link_analyzer import classify_host_speed
        from aether_dl.models import GrabbedItem

        class _FakeResp:
            def __init__(self, status_code: int, payload: dict, ctype: str = "application/json") -> None:
                self.status_code = status_code
                self._payload = payload
                self.headers = {"content-type": ctype}
                self.text = str(payload)

            def json(self) -> dict:
                return self._payload

        class _FakeClient:
            def __init__(self, routes: list) -> None:
                self._routes = routes

            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

            def get(self, url: str, **_kw):
                for idx, (method, pat, fn) in enumerate(self._routes):
                    if method == "GET" and pat in url:
                        return fn(url, _kw)
                raise AssertionError(f"Unexpected GET {url}")

            def post(self, url: str, **_kw):
                for idx, (method, pat, fn) in enumerate(self._routes):
                    if method == "POST" and pat in url:
                        return fn(url, _kw)
                raise AssertionError(f"Unexpected POST {url}")

        # 1. Debrid-Link account test & link unrestriction
        dl_client = _FakeClient([
            ("GET", "/v2/account/infos", lambda _u, _kw: _FakeResp(200, {
                "success": True,
                "value": {"username": "dl_user", "premium": True, "premiumLeft": 99999},
            })),
            ("POST", "/v2/downloader/add", lambda _u, _kw: _FakeResp(200, {
                "success": True,
                "value": {"downloadUrl": "https://cdn99.debrid-link.com/dl/Release.zip", "name": "Release.zip", "size": 5242880},
            })),
        ])
        with patch("aether_dl.debrid.httpx.Client", return_value=dl_client):
            acc_dl = test_account("debridlink", "dl-key-123")
            self.assertTrue(acc_dl["ok"])
            self.assertIn("dl_user", acc_dl["message"])
            self.assertIn("Premium", acc_dl["message"])
            it_dl = unrestrict_link("debridlink", "dl-key-123", "https://rapidgator.net/file/111/Release.zip")
            assert it_dl is not None
            self.assertEqual(it_dl.status, "ready")
            self.assertEqual(it_dl.filename, "Release.zip")
            self.assertEqual(it_dl.size_bytes, 5242880)
            self.assertEqual(it_dl.speed_tier, "debrid")
            self.assertEqual(it_dl.package_name, "Debrid (Debrid-Link)")
            self.assertTrue(it_dl.supports_range)

        # 2. Premiumize account test & link unrestriction
        pm_client = _FakeClient([
            ("GET", "/api/account/info", lambda _u, _kw: _FakeResp(200, {
                "status": "success",
                "customer_id": "pm_42",
                "premium_until": time.time() + 86400,
            })),
            ("POST", "/api/transfer/directdl", lambda _u, _kw: _FakeResp(200, {
                "status": "success",
                "location": "https://s4.energycdn.com/dl/Archive.7z",
                "filename": "Archive.7z",
                "filesize": 9876543,
            })),
        ])
        with patch("aether_dl.debrid.httpx.Client", return_value=pm_client):
            acc_pm = test_account("premiumize", "pm-key-abc")
            self.assertTrue(acc_pm["ok"])
            self.assertIn("pm_42", acc_pm["message"])
            self.assertIn("Premium", acc_pm["message"])
            it_pm = unrestrict_link("premiumize", "pm-key-abc", "https://katfile.com/xyz/Archive.7z")
            assert it_pm is not None
            self.assertEqual(it_pm.status, "ready")
            self.assertEqual(it_pm.filename, "Archive.7z")
            self.assertEqual(it_pm.size_bytes, 9876543)
            self.assertEqual(it_pm.speed_tier, "debrid")
            self.assertEqual(it_pm.package_name, "Debrid (Premiumize)")

        # 3. TorBox async polling (downloading -> download_present -> requestdl)
        poll_calls = [0]

        def _tb_mylist(_u, _kw):
            poll_calls[0] += 1
            if poll_calls[0] == 1:
                return _FakeResp(200, {"success": True, "data": {"id": 77, "download_state": "downloading", "download_present": False}})
            return _FakeResp(200, {"success": True, "data": {"id": 77, "download_state": "cached", "download_present": True, "name": "FastBundle.rar", "size": 333333}})

        tb_client = _FakeClient([
            ("POST", "/v1/api/webdl/createwebdownload", lambda _u, _kw: _FakeResp(200, {"success": True, "data": {"webdownload_id": 77}})),
            ("GET", "/v1/api/webdl/mylist", _tb_mylist),
            ("GET", "/v1/api/webdl/requestdl", lambda _u, _kw: _FakeResp(200, {"success": True, "data": "https://cdn.tb-edge.example/dl/FastBundle.rar"})),
        ])
        with (
            patch("aether_dl.debrid.httpx.Client", return_value=tb_client),
            patch("aether_dl.debrid.time.sleep", return_value=None),
        ):
            it_tb = unrestrict_link("torbox", "tb-key-999", "https://1fichier.com/?test77")
            assert it_tb is not None
            self.assertEqual(it_tb.status, "ready")
            self.assertEqual(poll_calls[0], 2)
            self.assertEqual(it_tb.filename, "FastBundle.rar")
            self.assertEqual(it_tb.size_bytes, 333333)
            self.assertEqual(it_tb.speed_tier, "debrid")
            self.assertEqual(it_tb.resolved_url, "https://cdn.tb-edge.example/dl/FastBundle.rar")

        # 4. AppSettings validates new providers & premium_multi_chunk; Bridge preserves Debrid Direct & DownloadManager unlocks multi-chunk
        cfg = AppSettings.from_dict({"debrid_provider": "debridlink", "premium_multi_chunk": False})
        self.assertEqual(cfg.debrid_provider, "debridlink")
        self.assertFalse(cfg.premium_multi_chunk)
        cfg_pm = AppSettings.from_dict({"debrid_provider": "premiumize", "premium_multi_chunk": True})
        self.assertEqual(cfg_pm.debrid_provider, "premiumize")
        self.assertTrue(cfg_pm.premium_multi_chunk)

        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "v1210.db")
            dm = DownloadManager(db, cfg)
            win = MagicMock()
            win.settings = cfg
            br = Bridge(win, db, dm, cfg)
            try:
                dl_obj = br._grabbed_to_download_item(it_tb)
                self.assertEqual(dl_obj.quality_label, "Debrid Direct")
                # Even on an unrecognized CDN domain, Debrid Direct gets full chunks
                self.assertEqual(
                    dm._effective_chunks_for_item(
                        "https://rapidgator.net/file/123",
                        "https://unknown-edge-99.example/dl/file.zip",
                        "rapidgator",
                        8,
                        quality_label=dl_obj.quality_label,
                        supports_range=True,
                    ),
                    8,
                )
                # Dynamic probing allows attempting full chunks on Rapidgator unless runtime-capped; Debrid always gets full chunks
                self.assertEqual(
                    dm._effective_chunks_for_item(
                        "https://rapidgator.net/file/123",
                        "https://pr1.rapidgator.net/dl/file.zip",
                        "rapidgator",
                        8,
                        quality_label="Direct",
                        supports_range=True,
                    ),
                    8,
                )
                dm._record_runtime_host_cap(("rapidgator",), 1)
                self.assertEqual(
                    dm._effective_chunks_for_item(
                        "https://rapidgator.net/file/123",
                        "https://pr1.rapidgator.net/dl/file.zip",
                        "rapidgator",
                        8,
                        quality_label="Direct",
                        supports_range=True,
                    ),
                    1,
                )
                dm.update_settings(cfg_pm)
                self.assertEqual(
                    dm._effective_chunks_for_item(
                        "https://rapidgator.net/file/123",
                        "https://1-2.download.real-debrid.com/dl/file.zip",
                        "rapidgator",
                        8,
                        quality_label="Debrid Direct",
                        supports_range=True,
                    ),
                    8,
                )

                # 5. Smart host speed classification & grabber_sort_fastest ranking
                self.assertEqual(classify_host_speed("https://rapidgator.net/file/1", is_debrid=True), (0, "debrid"))
                self.assertEqual(classify_host_speed("https://gofile.io/d/abc"), (1, "fast"))
                self.assertEqual(classify_host_speed("https://buzzheavier.com/abc"), (1, "fast"))
                self.assertEqual(classify_host_speed("https://example.org/app.zip"), (2, "standard"))
                self.assertEqual(classify_host_speed("https://rapidgator.net/file/1"), (3, "throttled"))

                with br._grab_lock:
                    br._grabbed = [
                        GrabbedItem(url="https://rapidgator.net/file/slow", filename="slow.zip", speed_tier="throttled"),
                        GrabbedItem(url="https://example.org/mid.zip", filename="mid.zip", speed_tier="standard"),
                        GrabbedItem(url="https://gofile.io/d/fast", filename="fast.zip", speed_tier="fast"),
                        it_dl,
                    ]
                br._execute_action("grabber_sort_fastest", {})
                with br._grab_lock:
                    ordered = [g.filename for g in br._grabbed]
                self.assertEqual(ordered, ["Release.zip", "fast.zip", "mid.zip", "slow.zip"])
            finally:
                br.shutdown()
                dm.shutdown()
                db.close()

    def test_v130_deep_qc_fixes_mkv_instant_paste_retry_failed_and_ui(self) -> None:
        """v1.3.0 QC pass: MKV merge_output_format, force_start seeding guard, retry_failed, instant paste_and_grab, & UI integrity."""
        from unittest.mock import MagicMock, patch
        from aether_dl.bridge import Bridge
        from aether_dl.downloader import DownloadManager
        from aether_dl.models import AppSettings, DownloadItem

        # 1. MKV container selection must pass merge_output_format="mkv" to yt-dlp (never forced to mp4)
        dl_src = Path(__file__).resolve().parent.parent / "aether_dl" / "downloader.py"
        dl_text = dl_src.read_text(encoding="utf-8")
        self.assertIn('container if container in ("mp4", "webm", "mkv") else "mp4"', dl_text)

        with tempfile.TemporaryDirectory() as tmp:
            cfg = AppSettings(download_dir=tmp)
            db = Database(Path(tmp) / "v130.db")
            dm = DownloadManager(db, cfg)
            win = MagicMock()
            win.settings = cfg
            br = Bridge(win, db, dm, cfg)
            try:
                # 2. force_start must ignore seeding items
                seed_item = DownloadItem(
                    url="magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567",
                    filename="linux.iso",
                    save_dir=tmp,
                    engine="torrent",
                    status="seeding",
                )
                failed_http = DownloadItem(
                    url="https://example.org/a.bin",
                    filename="a.bin",
                    save_dir=tmp,
                    engine="http",
                    status="failed",
                    error="Timeout",
                )
                failed_webkit = DownloadItem(
                    url="https://rapidgator.net/file/123",
                    filename="rg.rar",
                    save_dir=tmp,
                    engine="webkit",
                    status="failed",
                    error="Expired",
                )
                paused_http = DownloadItem(
                    url="https://example.org/b.bin",
                    filename="b.bin",
                    save_dir=tmp,
                    engine="http",
                    status="paused",
                )
                with dm._lock:
                    for it in (seed_item, failed_http, failed_webkit, paused_http):
                        dm._items[it.id] = it
                        db.upsert_download(it)

                dm.force_start(seed_item.id)
                with dm._lock:
                    self.assertEqual(dm._items[seed_item.id].status, "seeding")
                    self.assertNotIn(seed_item.id, dm._active_threads)

                # 3. download_retry_failed requeues failed non-webkit items only and leaves paused/seeding/webkit untouched
                res = br._execute_action("download_retry_failed", {})
                self.assertEqual(res.get("count"), 1)
                with dm._lock:
                    self.assertEqual(dm._items[failed_http.id].status, "queued")
                    self.assertEqual(dm._items[failed_http.id].error, "")
                    self.assertEqual(dm._items[failed_webkit.id].status, "failed")
                    self.assertEqual(dm._items[paused_http.id].status, "paused")
                    self.assertEqual(dm._items[seed_item.id].status, "seeding")

                # 4. paste_and_grab forwards instant=True directly into grab_links_from_text without races
                grab_calls: list[tuple[str, str, bool]] = []
                with patch.object(
                    br,
                    "grab_links_from_text",
                    side_effect=lambda txt, source="manual", instant=False: (grab_calls.append((txt, source, instant)) or 1),
                ):
                    br._handle_paste_and_grab("req_1", "https://example.org/direct.zip", instant=True)
                    br._handle_paste_and_grab("req_2", "https://example.org/stage.zip", instant=False)
                self.assertEqual(
                    grab_calls,
                    [
                        ("https://example.org/direct.zip", "instant", True),
                        ("https://example.org/stage.zip", "paste", False),
                    ],
                )
            finally:
                br.shutdown()
                dm.shutdown()
                db.close()

        # 5. Frontend QC regression checks (scoped filter pills, no setTimeout paste race, settings grid alignment, Paused filter)
        ui_dir = Path(__file__).resolve().parent.parent / "aether_dl" / "ui"
        app_js = (ui_dir / "app.js").read_text(encoding="utf-8")
        styles_css = (ui_dir / "styles.css").read_text(encoding="utf-8")
        index_html = (ui_dir / "index.html").read_text(encoding="utf-8")

        self.assertIn('$$("#view-downloads .filter-pill")', app_js)
        self.assertIn('$$("#view-quotas .quota-filter-pill")', app_js)
        self.assertIn('callBackend("paste_and_grab", { instant: true })', app_js)
        self.assertNotIn('setTimeout(() => callBackend("grabber_start_selected"), 600)', app_js)
        self.assertIn("requestAnimationFrame(", app_js)
        self.assertIn("align-items: start;", styles_css)
        self.assertIn('data-filter="paused"', index_html)
        self.assertIn('id="btn-retry-failed"', index_html)
        self.assertIn('data-sgroup="browser"', index_html)
        self.assertIn('id="telemetry-debrid-btn"', index_html)

    def test_v131_deep_qc_engine_torrent_capture_and_ui(self):
        """v1.3.1 deep QC pass: TokenBucket low-rate fix, safe AppSettings, filename/header parsing, zip-slip, DB seeding recovery, torrent bencode/magnet/qB/rTorrent, capture host aliases/cookies, URL extraction & frontend polish."""
        import hashlib
        import zipfile
        from unittest.mock import patch
        from aether_dl.downloader import TokenBucketLimiter, extract_archive
        from aether_dl.mega_engine import parse_retry_after_header
        from aether_dl.net_utils import parse_content_disposition, sanitize_filename
        from aether_dl.link_analyzer import extract_urls, replace_media_ext
        from aether_dl.torrent_engine import (
            QBittorrentRpcManager,
            RtorrentSessionManager,
            parse_magnet_url,
            parse_torrent_bytes,
        )
        from aether_dl.web_capture import _cookie_header_for_url, is_allowed_capture_navigation

        # 1. TokenBucketLimiter must never deadlock when a single chunk > 1s rate cap (e.g., 64 KB at 32 KB/s)
        limiter = TokenBucketLimiter(kbps=32)
        with patch("aether_dl.downloader.time.sleep", return_value=None):
            fake_clock = [100.0]
            def _adv():
                fake_clock[0] += 0.25
                return fake_clock[0]
            with patch("aether_dl.downloader.time.monotonic", side_effect=_adv):
                limiter.consume(65536, lambda: False)

        # 2. AppSettings.from_dict tolerates blank/None/invalid numeric UI inputs
        s = AppSettings.from_dict({
            "speed_limit_kbps": "",
            "max_concurrent": None,
            "torrent_seed_ratio": "not-a-number",
            "torrent_listen_port": "",
        })
        self.assertEqual(s.speed_limit_kbps, 0)
        self.assertEqual(s.max_concurrent, 3)
        self.assertEqual(s.torrent_seed_ratio, 0.0)
        self.assertEqual(s.torrent_listen_port, 6881)

        # 3. UTF-8 byte-length cap preserving .tar.gz + RFC 5987 / spaces / empty Content-Disposition parsing
        long_utf8 = ("あ" * 100) + ".tar.gz"
        capped = sanitize_filename(long_utf8)
        self.assertTrue(capped.endswith(".tar.gz"))
        self.assertLessEqual(len(capped.encode("utf-8")), 240)
        self.assertEqual(
            parse_content_disposition("attachment; FILENAME*=UTF-8'en'hello%20world.zip"),
            "hello world.zip",
        )
        self.assertEqual(
            parse_content_disposition("attachment; filename=my cool file.mkv; size=123"),
            "my cool file.mkv",
        )
        self.assertIsNone(parse_content_disposition('attachment; filename=""'))

        # 4. RFC 9110 Retry-After HTTP-date parsing
        secs, exact = parse_retry_after_header({"retry-after": "Wed, 21 Oct 2099 07:28:00 GMT"})
        self.assertTrue(exact)
        self.assertGreater(secs, 0)

        # 5. Archive zip-slip ValueError must NOT fall through to unzip subprocess
        with tempfile.TemporaryDirectory() as tmp:
            bad_zip = Path(tmp) / "evil.zip"
            with zipfile.ZipFile(bad_zip, "w") as zf:
                zf.writestr("../escape.txt", "pwned")
            with self.assertRaises(ValueError):
                extract_archive(bad_zip)

        # 6. Database._recover_interrupted resets 'seeding' rows & zeroes upload_bps
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "seed.db"
            db = Database(db_path)
            try:
                it = DownloadItem(
                    id="seed-1",
                    url="magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567",
                    filename="linux.iso",
                    save_dir=tmp,
                    status="seeding",
                    engine="torrent",
                    upload_bps=125000.0,
                )
                db.upsert_download(it)
            finally:
                db.close()
            db2 = Database(db_path)
            try:
                rec = next((d for d in db2.get_all_downloads() if d.id == "seed-1"), None)
                self.assertIsNotNone(rec)
                self.assertEqual(rec.status, "paused")
                self.assertEqual(rec.upload_bps, 0.0)
            finally:
                db2.close()

        # 7. Torrent bencode verbatim infohash, magnet non-double-unquote, qB checkingUP, rTorrent d.is_meta
        non_canon_info = b"d4:name4:test12:piece lengthi16384e6:pieces20:" + (b"\x00" * 20) + b"6:lengthi100ee"
        non_canon_raw = b"d4:info" + non_canon_info + b"e"
        parsed_t = parse_torrent_bytes(non_canon_raw)
        self.assertEqual(parsed_t["info_hash"], hashlib.sha1(non_canon_info).hexdigest())

        mag = parse_magnet_url(
            "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567"
            "&tr=https%3A%2F%2Ftracker.example%2Fann%3Fkey%3Dabc%252Bdef"
        )
        self.assertEqual(mag["trackers"], ["https://tracker.example/ann?key=abc%2Bdef"])

        from unittest.mock import MagicMock
        qb = QBittorrentRpcManager()
        qb._base_url = "http://127.0.0.1:8089"
        r_chk = MagicMock(status_code=200)
        r_chk.json.return_value = [
            {
                "hash": "a" * 40,
                "name": "iso",
                "state": "checkingUP",
                "total_size": 1000,
                "completed": 400,
                "uploaded": 0,
                "dlspeed": 0,
                "upspeed": 0,
                "num_seeds": 0,
                "num_leechs": 0,
                "ratio": 0.0,
            }
        ]
        r_files = MagicMock(status_code=200)
        r_files.json.return_value = []
        with patch.object(qb, "ensure_running", return_value=True), patch("aether_dl.torrent_engine.httpx.Client") as c_cls:
            c_cls.return_value.__enter__.return_value.get.side_effect = [r_chk, r_files]
            st_qb = qb.tell_status("a" * 40)
            self.assertEqual(st_qb["status"], "active")
            self.assertEqual(st_qb["completedLength"], "400")

        rt = RtorrentSessionManager()
        with patch.object(rt, "_scgi_call", return_value=[
            ["iso.meta"], [0], [0], [0], [0], [0], [0], [0], [1], [1], [""], [1],
        ]):
            st_rt = rt.tell_status("b" * 40)
            self.assertEqual(st_rt["status"], "active")

        # 8. Capture host aliases, RFC 6265 path boundary, balanced URL parens, safe media ext replacement
        self.assertTrue(is_allowed_capture_navigation("https://rapidgator.net/file/123", "https://rg.to/file/123"))
        self.assertTrue(is_allowed_capture_navigation("https://ddownload.com/abc", "https://ddl.to/abc"))
        hdr = _cookie_header_for_url(
            [
                {"domain": "example.com", "path": "/dl", "name": "wrong", "value": "1"},
                {"domain": "example.com", "path": "/dload", "name": "right", "value": "2"},
            ],
            "https://example.com/dload/file.bin",
        )
        self.assertEqual(hdr, "right=2")
        self.assertEqual(
            extract_urls("See https://en.wikipedia.org/wiki/Python_(programming_language) now."),
            ["https://en.wikipedia.org/wiki/Python_(programming_language)"],
        )
        self.assertEqual(replace_media_ext("Python 3.12 Tutorial", ".mp3"), "Python 3.12 Tutorial.mp3")
        self.assertEqual(replace_media_ext("clip.mp4", ".mkv"), "clip.mkv")

        # 9. Frontend v1.3.1 regression checks
        ui_dir = Path(__file__).resolve().parent.parent / "aether_dl" / "ui"
        app_js = (ui_dir / "app.js").read_text(encoding="utf-8")
        styles_css = (ui_dir / "styles.css").read_text(encoding="utf-8")
        index_html = (ui_dir / "index.html").read_text(encoding="utf-8")

        self.assertIn('id="btn-grabber-toggle-sel"', index_html)
        self.assertIn('id="set-card-density"', index_html)
        self.assertIn('id="telemetry-quota-btn"', index_html)
        self.assertIn("error: item.error", app_js)
        self.assertIn("e.stopPropagation();", app_js)
        self.assertIn("function inspectDownload(", app_js)
        self.assertIn("--hairline-border:", styles_css)
        self.assertIn(".sidebar-scroll", styles_css)
        self.assertIn("@media (max-width: 1260px)", styles_css)

    def test_v132_deep_qc_fixes_and_ui_polish(self) -> None:
        """v1.3.2 deep QC pass: launcher/packaging, SpeedMeter, disk check, split archives, DB closed/etag/extracting recovery, anchored Content-Disposition, torrent private/meta/checking guards, link_analyzer FTP/redirect/audio-only, Nextcloud anchor, Debrid host_key, preintercept redirect safety & frontend UX polish."""
        from unittest.mock import MagicMock, patch
        from aether_dl.database import Database
        from aether_dl.downloader import SpeedMeter, _ensure_disk_space, _split_archive_info
        from aether_dl.host_resolvers import _NEXTCLOUD_SHARE_PATH_RE
        from aether_dl.link_analyzer import (
            _should_check_query_redirect,
            analyze_url,
            extract_urls,
            resolve_grabbed_media_selection,
        )
        from aether_dl.models import DownloadItem, GrabbedItem
        from aether_dl.net_utils import parse_content_disposition
        from aether_dl.torrent_engine import (
            Aria2RpcManager,
            RtorrentSessionManager,
            TransmissionRpcManager,
            _looks_like_private_magnet,
            analyze_torrent_source,
        )
        from aether_dl.web_capture import is_preintercept_download_url

        repo_root = Path(__file__).resolve().parent.parent

        # 1. Launcher & packaging fixes
        run_sh = (repo_root / "run.sh").read_text(encoding="utf-8")
        build_sh = (repo_root / "scripts" / "build-release.sh").read_text(encoding="utf-8")
        self.assertIn("readlink -f", run_sh)
        self.assertNotIn('cd "$SCRIPT_DIR"', run_sh)
        self.assertNotIn('exec bash "$TMP_DIR', build_sh)
        self.assertIn("APP_VERSION=", build_sh)

        # 2. SpeedMeter O(1) warm-up, disk space check, split archive detection, anchored Content-Disposition
        sm = SpeedMeter()
        self.assertGreater(sm.add(1024 * 512, now=10.5), 0.0)
        self.assertGreater(sm.add(1024 * 512, now=11.0), 0.0)
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(RuntimeError):
                _ensure_disk_space(Path(tmp), 10**18)
        self.assertEqual(_split_archive_info("release.part1.rar"), ("release", 1))
        self.assertEqual(_split_archive_info("release.part02.rar"), ("release", 2))
        self.assertEqual(_split_archive_info("backup.7z.001"), ("backup.7z", 1))
        self.assertEqual(_split_archive_info("pack.zip.003"), ("pack.zip", 3))
        self.assertIsNone(parse_content_disposition('inline; x-filename="spoof.exe"'))
        self.assertEqual(parse_content_disposition('attachment; filename="real.zip"'), "real.zip")

        # 3. Database etag/last_modified persistence, _closed guard & interrupted extracting recovery
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "v132.db"
            final_file = Path(tmp) / "archive.zip"
            final_file.write_bytes(b"zipdata")
            db1 = Database(db_path)
            item_etag = DownloadItem(
                url="https://example.com/file.bin",
                filename="file.bin",
                save_dir=tmp,
                etag='"abc-123"',
                last_modified="Mon, 01 Jan 2026 00:00:00 GMT",
            )
            item_ext = DownloadItem(
                url="https://example.com/archive.zip",
                filename="archive.zip",
                save_dir=tmp,
                status="extracting",
            )
            db1.upsert_download(item_etag)
            db1.upsert_download(item_ext)
            db1.close()
            # Closed DB must not raise on post-close calls
            self.assertEqual(db1.get_all_downloads(), [])

            db2 = Database(db_path)
            loaded = {d.id: d for d in db2.get_all_downloads()}
            self.assertEqual(loaded[item_etag.id].etag, '"abc-123"')
            self.assertEqual(loaded[item_etag.id].last_modified, "Mon, 01 Jan 2026 00:00:00 GMT")
            self.assertEqual(loaded[item_ext.id].status, "completed")
            self.assertIn("extraction was interrupted", loaded[item_ext.id].error.lower())
            db2.close()

        # 4. BitTorrent private magnet, malformed magnet, aria2 seed-ratio, Transmission checking, rTorrent handoff grace
        priv_mag = "magnet:?xt=urn:btih:" + "a" * 40 + "&tr=https%3A%2F%2Ftracker.example.org%2Fpasskey%2Fsecret1234567890%2Fannounce"
        self.assertTrue(_looks_like_private_magnet(priv_mag))
        bad_mag = analyze_torrent_source("magnet:?xt=urn:btih:NOT_VALID_HASH")
        self.assertEqual(len(bad_mag), 1)
        self.assertEqual(bad_mag[0].status, "error")

        a2 = Aria2RpcManager()
        with patch.object(a2, "ensure_running", return_value="http://127.0.0.1:1/jsonrpc"), \
             patch.object(a2, "_call", return_value="gid_priv") as mock_a2_rpc:
            a2.add_magnet(priv_mag, Path("/tmp"))
            add_opts = mock_a2_rpc.call_args[0][1][1]
            self.assertNotIn("bt-tracker", add_opts)

        tr = TransmissionRpcManager()
        with patch.object(tr, "ensure_running"), \
             patch.object(tr, "_rpc_call", return_value={
                 "torrents": [{
                     "hashString": "c" * 40,
                     "name": "c" * 40,
                     "status": 2,
                     "totalSize": 0,
                     "haveValid": 0,
                     "downloadedEver": 0,
                     "uploadedEver": 0,
                     "rateDownload": 0,
                     "rateUpload": 0,
                     "percentDone": 1.0,
                     "metadataPercentComplete": 0.0,
                     "peersConnected": 0,
                     "peersSendingToUs": 0,
                     "error": 0,
                     "errorString": "",
                     "isFinished": False,
                 }]
             }):
            st_tr = tr.tell_status("c" * 40)
            self.assertEqual(st_tr["status"], "active")
            self.assertEqual(st_tr.get("bittorrent", {}).get("info", {}).get("name", ""), "")

        rt = RtorrentSessionManager()
        rt._last_is_meta["D" * 40] = time.monotonic()
        with patch.object(rt, "ensure_running"), patch.object(rt, "_scgi_call", side_effect=[
            "Real Name", 1000, 1000, 0, 0, 0, 1, 1, 0, 0, "", 0, 0
        ]):
            st_rt_grace = rt.tell_status("d" * 40)
            self.assertEqual(st_rt_grace["status"], "active")

        # 5. LinkAnalyzer FTP dispatch, query-redirect scoping, magnet non-expansion, audio-only selection
        with patch("aether_dl.link_analyzer._analyze_ftp", return_value=[GrabbedItem(url="ftp://example.com/a.bin", filename="a.bin", engine="ftp")]) as mock_ftp:
            res_ftp = analyze_url("ftp://example.com/a.bin")
            self.assertEqual(len(res_ftp), 1)
            self.assertEqual(res_ftp[0].engine, "ftp")
            mock_ftp.assert_called_once()
        self.assertFalse(_should_check_query_redirect("https://github.com/org/repo/releases/tag/v1?r=https%3A%2F%2Fevil.example%2Fx"))
        self.assertTrue(_should_check_query_redirect("https://example.com/out?url=https%3A%2F%2Ftarget.example%2Ffile.zip"))
        mag_brackets = "magnet:?xt=urn:btih:" + "e" * 40 + "&dn=Show[01-05].mkv"
        self.assertEqual(extract_urls(mag_brackets), [mag_brackets])

        audio_g = GrabbedItem(
            url="https://soundcloud.com/artist/track",
            filename="Track.mp3",
            engine="ytdlp",
            category="audio",
            selected_format="audio_best",
            audio_streams=[{"ext": "m4a", "abr": 256, "acodec": "mp4a.40.2", "filesize": 5_000_000}],
        )
        resolve_grabbed_media_selection(audio_g)
        self.assertEqual(audio_g.category, "audio")
        self.assertGreaterEqual(audio_g.size_bytes, 5_000_000)

        # 6. Nextcloud regex safety, preintercept redirect safety, & frontend v1.3.2 regression checks
        self.assertIsNone(_NEXTCLOUD_SHARE_PATH_RE.match("/r/linux/s/AbCdEf1234"))
        self.assertIsNotNone(_NEXTCLOUD_SHARE_PATH_RE.match("/s/AbCdEf1234"))
        self.assertFalse(
            is_preintercept_download_url(
                "https://app.box.com/s/abcdef123456",
                "https://box.com/s/abcdef123456",
                current_url="https://box.com/s/abcdef123456",
                is_redirect=True,
            )
        )

        ui_dir = repo_root / "aether_dl" / "ui"
        app_js = (ui_dir / "app.js").read_text(encoding="utf-8")
        styles_css = (ui_dir / "styles.css").read_text(encoding="utf-8")
        index_html = (ui_dir / "index.html").read_text(encoding="utf-8")

        self.assertIn('id="dl-sort"', index_html)
        self.assertIn('id="hist-sort"', index_html)
        self.assertIn('id="search-grabber"', index_html)
        self.assertIn('id="btn-grabber-clear-errors"', index_html)
        self.assertIn('id="inspector-backdrop"', index_html)
        self.assertIn('[data-role="chunks-wrap"]:empty', styles_css)
        self.assertIn("--popover-shadow:", styles_css)
        self.assertIn("--accent-purple:", styles_css)
        self.assertIn('html[data-density="compact"] .grab-card', styles_css)
        self.assertIn("@media (max-width: 1020px)", styles_css)
        self.assertIn("prefers-reduced-motion", styles_css)
        self.assertIn("grabber_remove_package", app_js)
        self.assertIn("grabber_clear_errors", app_js)
        self.assertIn("!e.altKey", app_js)
        self.assertIn("renderedHistorySig", app_js)

    def test_archive_encryption_detection_and_password_list(self) -> None:
        import struct
        import zlib
        from aether_dl.downloader import detect_archive_encryption

        # 1. ZIP header + central directory detection
        plain_zip_buf = bytearray()
        with tempfile.TemporaryDirectory() as tmp:
            p_plain = Path(tmp) / "plain.zip"
            with zipfile.ZipFile(p_plain, "w") as zf:
                zf.writestr("hello.txt", "world")
            plain_zip_buf.extend(p_plain.read_bytes())
        self.assertIs(detect_archive_encryption(bytes(plain_zip_buf)), False)

        # Flip bit 0 on Local File Header -> detected from first 30 bytes alone
        enc_lfh = bytearray(plain_zip_buf[:64])
        enc_lfh[6] |= 0x01
        self.assertIs(detect_archive_encryption(bytes(enc_lfh)), True)

        # Unencrypted LFH + encrypted entry in Central Directory tail
        enc_cd = bytearray(plain_zip_buf)
        cd_idx = enc_cd.find(b"PK\x01\x02")
        self.assertGreater(cd_idx, 0)
        enc_cd[cd_idx + 8] |= 0x01
        self.assertIs(
            detect_archive_encryption(bytes(plain_zip_buf[:64]), tail_bytes=bytes(enc_cd), total_bytes=len(enc_cd)),
            True,
        )

        # 2. RAR4 header-encrypted & file-encrypted & plain
        rar4_magic = b"Rar!\x1a\x07\x00"
        rar4_mhd_enc = rar4_magic + struct.pack("<HBHH", 0, 0x73, 0x0080, 13) + b"\x00" * 6
        self.assertIs(detect_archive_encryption(rar4_mhd_enc), True)
        rar4_fhd_enc = (
            rar4_magic
            + struct.pack("<HBHH", 0, 0x73, 0x0000, 13) + b"\x00" * 6
            + struct.pack("<HBHH", 0, 0x74, 0x0004, 32) + b"\x00" * 25
        )
        self.assertIs(detect_archive_encryption(rar4_fhd_enc), True)
        rar4_plain = (
            rar4_magic
            + struct.pack("<HBHH", 0, 0x73, 0x0000, 13) + b"\x00" * 6
            + struct.pack("<HBHH", 0, 0x74, 0x0000, 32) + b"\x00" * 25
        )
        self.assertIs(detect_archive_encryption(rar4_plain), False)

        # 3. RAR5 archive encryption header, file extra encryption record, and plain
        rar5_magic = b"Rar!\x1a\x07\x01\x00"
        rar5_enc_hdr = rar5_magic + b"\x00\x00\x00\x00" + bytes([3, 4, 0, 0])
        self.assertIs(detect_archive_encryption(rar5_enc_hdr), True)
        # Main header (type 1, size 2) + File header (type 2, flags 1=has_extra, extra_size=3, extra=[rec_size=2, rec_type=1, pad=0])
        main_blk = b"\x00\x00\x00\x00" + bytes([2, 1, 0])
        file_body = bytes([2, 1, 3, 0, 0, 2, 1, 0])  # type=2, flags=1, extra_size=3, 2 dummy bytes, extra: rec_size=2, rec_type=1, payload=0
        rar5_file_enc = rar5_magic + main_blk + b"\x00\x00\x00\x00" + bytes([len(file_body)]) + file_body
        self.assertIs(detect_archive_encryption(rar5_file_enc), True)
        plain_body = bytes([2, 0, 0, 0])
        rar5_plain = rar5_magic + main_blk + b"\x00\x00\x00\x00" + bytes([len(plain_body)]) + plain_body
        self.assertIs(detect_archive_encryption(rar5_plain), False)

        # 4. 7z header + tail with 7zAES coder vs plain LZMA2
        nh_enc = b"\x17\x06\x07\x0b\x01\x00\x01\x24\x06\xf1\x07\x01\x02\x00\x00"
        sz_head = b"7z\xbc\xaf\x27\x1c\x00\x04\x00\x00\x00\x00" + struct.pack("<QQI", 1000, len(nh_enc), 0)
        sz_total = 32 + 1000 + len(nh_enc)
        self.assertIs(detect_archive_encryption(sz_head, tail_bytes=b"\x00" * 100 + nh_enc, total_bytes=sz_total), True)
        nh_plain = b"\x01\x04\x06\x07\x0b\x01\x00\x01\x01\x21\x00"
        sz_head_p = b"7z\xbc\xaf\x27\x1c\x00\x04\x00\x00\x00\x00" + struct.pack("<QQI", 1000, len(nh_plain), 0)
        self.assertIs(
            detect_archive_encryption(sz_head_p, tail_bytes=b"\x00" * 100 + nh_plain, total_bytes=32 + 1000 + len(nh_plain)),
            False,
        )
        self.assertIsNone(detect_archive_encryption(b"not an archive at all"))

        # 5. Settings & DB persistence for archive_passwords (preserves intentional spaces, strips blank/CR/LF) and password_protected
        cfg = AppSettings.from_dict({"archive_passwords": ["  pass1 ", "", "   ", "pass2\r\n", "  pass1 "]})
        self.assertEqual(cfg.archive_passwords, ["  pass1 ", "pass2"])

        # Build a valid ZipCrypto-encrypted ZIP in pure Python (supported by stdlib zipfile.extractall)
        def _make_encrypted_zip(filename: str, content: bytes, password: str) -> bytes:
            k0, k1, k2 = 0x12345678, 0x23456789, 0x34567890
            crctab = []
            for n in range(256):
                c = n
                for _ in range(8):
                    c = (0xEDB88320 ^ (c >> 1)) if (c & 1) else (c >> 1)
                crctab.append(c)

            def _upd(ch: int) -> None:
                nonlocal k0, k1, k2
                k0 = crctab[(k0 ^ ch) & 0xFF] ^ (k0 >> 8)
                k1 = ((k1 + (k0 & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
                k2 = crctab[(k2 ^ (k1 >> 24)) & 0xFF] ^ (k2 >> 8)

            for b in password.encode("utf-8"):
                _upd(b)

            crc = zlib.crc32(content) & 0xFFFFFFFF
            enc_hdr_plain = bytes([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, (crc >> 24) & 0xFF])
            enc_out = bytearray()
            for ch in enc_hdr_plain + content:
                temp = (k2 | 2) & 0xFFFF
                keystream = ((temp * (temp ^ 1)) >> 8) & 0xFF
                enc_out.append(ch ^ keystream)
                _upd(ch)

            name_b = filename.encode("utf-8")
            lfh = struct.pack(
                "<IHHHHHIIIHH",
                0x04034B50, 20, 0x0001, 0, 0, 0, crc, len(enc_out), len(content), len(name_b), 0
            ) + name_b
            cd_offset = len(lfh) + len(enc_out)
            cd = struct.pack(
                "<IHHHHHHIIIHHHHHII",
                0x02014B50, 20, 20, 0x0001, 0, 0, 0, crc, len(enc_out), len(content), len(name_b), 0, 0, 0, 0, 0, 0
            ) + name_b
            eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(cd), cd_offset, 0)
            return lfh + bytes(enc_out) + cd + eocd

        secret_payload = b"Top Secret Archive Payload!"
        enc_zip_bytes = _make_encrypted_zip("secret.txt", secret_payload, "s3cr3t!")

        class _EncZipHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_HEAD(self) -> None:  # noqa: N802
                self.send_response(200)
                self.send_header("Content-Type", "application/zip")
                self.send_header("Content-Length", str(len(enc_zip_bytes)))
                self.end_headers()

            def do_GET(self) -> None:  # noqa: N802
                self.send_response(200)
                self.send_header("Content-Type", "application/zip")
                self.send_header("Content-Length", str(len(enc_zip_bytes)))
                self.end_headers()
                self.wfile.write(enc_zip_bytes)

        srv = _ThreadedHTTPServer(("127.0.0.1", 0), _EncZipHandler)
        srv_port = srv.server_address[1]
        srv_t = threading.Thread(target=srv.serve_forever, daemon=True)
        srv_t.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                # Without password -> raises clear password-protected error
                zip_on_disk = Path(tmp) / "locked.zip"
                zip_on_disk.write_bytes(enc_zip_bytes)
                with self.assertRaises(RuntimeError) as ctx_err:
                    extract_archive(zip_on_disk, passwords=[])
                self.assertIn("password-protected", str(ctx_err.exception).lower())

                # Full download + early detection right as bytes arrive + auto-extract using saved list
                db = Database(Path(tmp) / "enc_dl.db")
                settings = AppSettings(
                    download_dir=tmp,
                    auto_extract=True,
                    archive_passwords=["wrong1", "s3cr3t!"],
                    notifications=False,
                )
                db.save_settings(settings)
                self.assertEqual(db.load_settings().archive_passwords, ["wrong1", "s3cr3t!"])

                toasts: list[tuple[str, str, str]] = []
                mgr = DownloadManager(db, settings, on_toast=lambda t, m, k: toasts.append((t, m, k)))
                try:
                    item = DownloadItem(
                        url=f"http://127.0.0.1:{srv_port}/vault.zip",
                        filename="vault.zip",
                        save_dir=tmp,
                        category="archive",
                        auto_extract=True,
                    )
                    mgr.enqueue_items([item])
                    deadline = time.monotonic() + 10.0
                    final_snap = None
                    while time.monotonic() < deadline:
                        snap = mgr.get_snapshot()["downloads"][0]
                        if snap["status"] == "completed":
                            final_snap = snap
                            break
                        self.assertNotEqual(snap["status"], "failed", f"Download failed: {snap['error']}")
                        time.sleep(0.05)
                    self.assertIsNotNone(final_snap)
                    self.assertTrue(final_snap["password_protected"])
                    self.assertEqual(final_snap["error"], "")
                    self.assertTrue(any("Password-Protected" in t[0] for t in toasts))
                    extracted = Path(tmp) / "vault" / "secret.txt"
                    self.assertTrue(extracted.exists())
                    self.assertEqual(extracted.read_bytes(), secret_payload)
                finally:
                    mgr.shutdown()
                    db.close()

                # Verify password_protected persisted to SQLite + test on_password_detected & manual set_archive_password
                db2 = Database(Path(tmp) / "enc_dl.db")
                try:
                    reloaded = db2.get_all_downloads()
                    self.assertEqual(len(reloaded), 1)
                    self.assertTrue(reloaded[0].password_protected)
                finally:
                    db2.close()

                # Empty password list -> fires on_password_detected(has_passwords=False), then user enters password via Bridge
                db3 = Database(Path(tmp) / "enc_prompt.db")
                empty_cfg = AppSettings(
                    download_dir=tmp,
                    auto_extract=True,
                    archive_passwords=[],
                    notifications=False,
                )
                detected_events: list[dict[str, object]] = []
                mgr3 = DownloadManager(
                    db3,
                    empty_cfg,
                    on_password_detected=lambda info: detected_events.append(info),
                )
                try:
                    item3 = DownloadItem(
                        url=f"http://127.0.0.1:{srv_port}/prompted.zip",
                        filename="prompted.zip",
                        save_dir=tmp,
                        category="archive",
                        auto_extract=True,
                    )
                    mgr3.enqueue_items([item3])
                    deadline = time.monotonic() + 10.0
                    snap3 = None
                    while time.monotonic() < deadline:
                        s = mgr3.get_snapshot()["downloads"][0]
                        if s["status"] == "completed":
                            snap3 = s
                            break
                        time.sleep(0.05)
                    self.assertIsNotNone(snap3)
                    self.assertTrue(snap3["password_protected"])
                    self.assertIn("password-protected", snap3["error"].lower())
                    self.assertEqual(len(detected_events), 1)
                    self.assertFalse(detected_events[0]["has_passwords"])
                    self.assertFalse(detected_events[0]["is_continuation"])

                    # Simulate modal opened while downloading (extract_now=False) but submitted after download already finished
                    res_pw = mgr3.set_archive_password(item3.id, "s3cr3t!", save_to_list=True, extract_now=False)
                    self.assertTrue(res_pw["ok"])
                    self.assertTrue(res_pw["settings_updated"])
                    self.assertTrue(res_pw["extracting"])
                    self.assertIn("s3cr3t!", mgr3.settings.archive_passwords)

                    deadline = time.monotonic() + 10.0
                    extracted3 = Path(tmp) / "prompted" / "secret.txt"
                    while time.monotonic() < deadline:
                        s = mgr3.get_snapshot()["downloads"][0]
                        if s["status"] == "completed" and extracted3.exists():
                            break
                        time.sleep(0.05)
                    self.assertTrue(extracted3.exists())
                    self.assertEqual(extracted3.read_bytes(), secret_payload)
                finally:
                    mgr3.shutdown()
                    db3.close()
        finally:
            srv.shutdown()
            srv.server_close()

        repo_root = Path(__file__).resolve().parent.parent
        index_html = (repo_root / "aether_dl" / "ui" / "index.html").read_text(encoding="utf-8")
        app_js = (repo_root / "aether_dl" / "ui" / "app.js").read_text(encoding="utf-8")
        styles_css = (repo_root / "aether_dl" / "ui" / "styles.css").read_text(encoding="utf-8")
        self.assertIn('id="set-archive-pw-input"', index_html)
        self.assertIn('id="archive-pw-list"', index_html)
        self.assertIn("archive_passwords", app_js)
        self.assertIn("status-locked", app_js)
        self.assertIn("openArchivePasswordModal", app_js)
        self.assertIn("archive_password_detected", app_js)
        self.assertIn("persistent", app_js)
        self.assertIn(".chip.status-locked", styles_css)
        self.assertIn(".toast-close", styles_css)

    def test_archive_password_polish_and_range_probe_fallback(self) -> None:
        """Verify lock-chip empty collapse, multi-line textarea paste, auto_extract enable on in-progress password set, empty dest cleanup, and safe HEAD-without-Accept-Ranges probing."""
        repo_root = Path(__file__).resolve().parent.parent
        index_html = (repo_root / "aether_dl" / "ui" / "index.html").read_text(encoding="utf-8")
        styles_css = (repo_root / "aether_dl" / "ui" / "styles.css").read_text(encoding="utf-8")
        self.assertIn('[data-role="lock-chip-wrap"]:empty', styles_css)
        self.assertIn('<textarea id="set-archive-pw-input"', index_html)
        self.assertIn(".settings-col", styles_css)
        app_js = (repo_root / "aether_dl" / "ui" / "app.js").read_text(encoding="utf-8")
        self.assertIn("function layoutSettingsMasonry(", app_js)

        # 1. set_archive_password enables auto_extract for in-progress downloads even when global auto_extract is False
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "pw_polish.db")
            cfg = AppSettings(download_dir=tmp, auto_extract=False, notifications=False)
            mgr = DownloadManager(db, cfg)
            try:
                it = DownloadItem(
                    url="https://example.com/secret.zip",
                    filename="secret.zip",
                    save_dir=tmp,
                    status="paused",
                    auto_extract=False,
                )
                with mgr._lock:
                    mgr._items[it.id] = it
                    db.upsert_download(it)
                res = mgr.set_archive_password(it.id, "my-secret", save_to_list=True, extract_now=False)
                self.assertTrue(res["ok"])
                self.assertFalse(res["extracting"])
                self.assertTrue(mgr._items[it.id].auto_extract)
                self.assertTrue(mgr._items[it.id].password_protected)
            finally:
                mgr.shutdown()
                db.close()

        # 2. Failed extraction cleans up empty newly created destination directory
        with tempfile.TemporaryDirectory() as tmp:
            corrupt_zip = Path(tmp) / "broken_enc.zip"
            corrupt_zip.write_bytes(b"PK\x03\x04\x14\x00\x01\x00" + b"\x00" * 60)
            with self.assertRaises(RuntimeError):
                extract_archive(corrupt_zip, passwords=["wrong"])
            self.assertFalse((Path(tmp) / "broken_enc").exists())

        # 3. Safe HEAD (200 OK omitting Accept-Ranges) -> Range: bytes=0-0 probe unlocks multi-chunk on normal hosts
        payload = os.urandom(2 * 1024 * 1024)
        expected_sha = hashlib.sha256(payload).hexdigest()
        head_calls = {"count": 0}

        class _OmitAcceptRangesHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_HEAD(self) -> None:  # noqa: N802
                head_calls["count"] += 1
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()

            def do_GET(self) -> None:  # noqa: N802
                rng = self.headers.get("Range") or ""
                if rng.startswith("bytes="):
                    s_str, e_str = rng.replace("bytes=", "").strip().split("-", 1)
                    start = int(s_str) if s_str else 0
                    end = min(int(e_str) if e_str else len(payload) - 1, len(payload) - 1)
                    body = payload[start : end + 1]
                    self.send_response(206)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Range", f"bytes {start}-{end}/{len(payload)}")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)

        srv = _ThreadedHTTPServer(("127.0.0.1", 0), _OmitAcceptRangesHandler)
        srv_port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                db = Database(Path(tmp) / "range_probe.db")
                cfg = AppSettings(download_dir=tmp, chunks_per_download=4, auto_extract=False, notifications=False)
                mgr = DownloadManager(db, cfg)
                try:
                    # Normal direct item discovers Range support via bytes=0-0 fallback and downloads in 4 chunks
                    it_norm = DownloadItem(
                        url=f"http://127.0.0.1:{srv_port}/normal.bin",
                        filename="normal.bin",
                        save_dir=tmp,
                        supports_range=False,
                        total_bytes=0,
                    )
                    mgr.enqueue_items([it_norm])
                    deadline = time.monotonic() + 10.0
                    snap_norm = None
                    while time.monotonic() < deadline:
                        s = next(d for d in mgr.get_snapshot()["downloads"] if d["id"] == it_norm.id)
                        if s["status"] == "completed":
                            snap_norm = s
                            break
                        self.assertNotEqual(s["status"], "failed", f"Normal download failed: {s['error']}")
                        time.sleep(0.05)
                    self.assertIsNotNone(snap_norm)
                    self.assertEqual(len(snap_norm["chunks"]), 4)
                    self.assertEqual(hashlib.sha256((Path(tmp) / "normal.bin").read_bytes()).hexdigest(), expected_sha)

                    # Captured single-use item (supports_range=False) STILL skips HEAD probe completely
                    head_before = head_calls["count"]
                    it_cap = DownloadItem(
                        url=f"http://127.0.0.1:{srv_port}/single_use.bin",
                        filename="single_use.bin",
                        save_dir=tmp,
                        quality_label="Captured",
                        supports_range=False,
                        total_bytes=0,
                    )
                    mgr.enqueue_items([it_cap])
                    deadline = time.monotonic() + 10.0
                    snap_cap = None
                    while time.monotonic() < deadline:
                        s = next(d for d in mgr.get_snapshot()["downloads"] if d["id"] == it_cap.id)
                        if s["status"] == "completed":
                            snap_cap = s
                            break
                        self.assertNotEqual(s["status"], "failed", f"Captured download failed: {s['error']}")
                        time.sleep(0.05)
                    self.assertIsNotNone(snap_cap)
                    self.assertEqual(head_calls["count"], head_before)
                    self.assertEqual(hashlib.sha256((Path(tmp) / "single_use.bin").read_bytes()).hexdigest(), expected_sha)
                finally:
                    mgr.shutdown()
                    db.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_v134_multi_chunk_probe_stepdown_premium_and_host_caps(self) -> None:
        """Verify v1.3.4 multi-chunk fixes: probe_http Range fallback, adaptive step-down & TTL caps,
        expired-URL refresh without poisoning, premium_multi_chunk end-to-end, domain-boundary matching,
        soft host caps, Debrid CDN hints, and yt-dlp concurrent_fragment_downloads."""
        import hashlib
        import http.server
        import socketserver
        from unittest.mock import MagicMock, patch

        from aether_dl.bridge import Bridge
        from aether_dl.downloader import (
            DEBRID_CDN_HINTS,
            _host_matches_token,
        )
        from aether_dl.models import GrabbedItem
        from aether_dl.net_utils import probe_http
        from aether_dl.web_capture import should_handoff_to_http, should_keep_browser_stream

        # 1. Domain-boundary matching prevents substring false positives
        self.assertTrue(_host_matches_token("dl.rg.to", "rg.to"))
        self.assertTrue(_host_matches_token("rg.to", "rg.to"))
        self.assertFalse(_host_matches_token("org.today", "rg.to"))
        self.assertTrue(_host_matches_token("s1.fileq.net", "fileq"))
        self.assertFalse(_host_matches_token("filequeue.example.com", "fileq"))
        self.assertTrue(_host_matches_token("k2s.cc", "k2s"))
        self.assertFalse(_host_matches_token("myk2s.example.com", "k2s"))
        self.assertTrue(_host_matches_token("dl1.fikper-cdn.net", "fikper-cdn"))
        self.assertIn("debrid.link", DEBRID_CDN_HINTS)
        self.assertIn("tb-cdn", DEBRID_CDN_HINTS)

        # 2. Soft caps vs strict hosts & premium_multi_chunk browser stream bypass
        self.assertTrue(should_keep_browser_stream("https://rapidgator.net/file/1", "https://pr1.rapidgator.net/dl/1"))
        self.assertFalse(
            should_keep_browser_stream(
                "https://rapidgator.net/file/1",
                "https://pr1.rapidgator.net/dl/1",
                premium_multi_chunk=True,
            )
        )
        self.assertFalse(should_keep_browser_stream("https://workupload.com/file/abc", "https://fs1.workupload.com/dl/abc"))
        self.assertFalse(should_keep_browser_stream("https://vikingfile.com/f/abc", "https://cdn.vikingfile.com/abc"))
        self.assertFalse(should_keep_browser_stream("https://dailyuploads.net/xzmnm3c5gkxr", "https://s1.dailyuploads.net/d/abc/file.rar"))

        payload = os.urandom(1_600_000)
        expected_sha = hashlib.sha256(payload).hexdigest()
        probe_stats = {"range_gets": 0, "max_part_len": 0}
        stepdown_state = {"calls": 0}

        class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        class _V134Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_HEAD(self) -> None:  # noqa: N802
                if self.path == "/omit-ar":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                elif self.path == "/omit-clen":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Accept-Ranges", "bytes")
                    self.end_headers()
                elif self.path == "/ar-none":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Accept-Ranges", "none")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                elif self.path == "/head-404":
                    self.send_response(404)
                    self.end_headers()
                elif self.path in ("/max2", "/expired", "/fresh", "/premium-cap"):
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(payload)))
                    if self.path != "/premium-cap":
                        self.send_header("Accept-Ranges", "bytes")
                    self.end_headers()
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_GET(self) -> None:  # noqa: N802
                rng = self.headers.get("Range") or ""
                if self.path == "/ar-none":
                    probe_stats["range_gets"] += 1
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    return
                if self.path == "/expired":
                    self.send_response(403)
                    self.end_headers()
                    return
                if rng.startswith("bytes="):
                    s_str, e_str = rng.replace("bytes=", "").strip().split("-", 1)
                    start = int(s_str) if s_str else 0
                    end = min(int(e_str) if e_str else len(payload) - 1, len(payload) - 1)
                    span = end - start + 1
                    if self.path == "/max2" and span < (len(payload) // 2):
                        # Reject 8-chunk (200KB) and 4-chunk (400KB) ranges; allow 2-chunk (800KB)
                        stepdown_state["calls"] += 1
                        self.send_response(503)
                        self.end_headers()
                        return
                    body = payload[start : end + 1]
                    self.send_response(206)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Range", f"bytes {start}-{end}/{len(payload)}")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)

        srv = _ThreadedHTTPServer(("127.0.0.1", 0), _V134Handler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            # 3. probe_http discovers Range & size when HEAD omits Accept-Ranges, omits Content-Length, or returns 404
            info_ar = probe_http(f"http://127.0.0.1:{port}/omit-ar")
            self.assertTrue(info_ar["supports_range"])
            self.assertEqual(info_ar["content_length"], len(payload))
            self.assertTrue(should_handoff_to_http(info_ar))

            info_cl = probe_http(f"http://127.0.0.1:{port}/omit-clen")
            self.assertTrue(info_cl["supports_range"])
            self.assertEqual(info_cl["content_length"], len(payload))

            info_404 = probe_http(f"http://127.0.0.1:{port}/head-404")
            self.assertTrue(info_404["supports_range"])
            self.assertEqual(info_404["content_length"], len(payload))

            # Explicit Accept-Ranges: none does NOT trigger an extra Range GET
            before_gets = probe_stats["range_gets"]
            info_none = probe_http(f"http://127.0.0.1:{port}/ar-none")
            self.assertFalse(info_none["supports_range"])
            self.assertEqual(probe_stats["range_gets"], before_gets)

            with tempfile.TemporaryDirectory() as tmp:
                db = Database(Path(tmp) / "v134.db")
                cfg = AppSettings(download_dir=tmp, chunks_per_download=8, auto_extract=False, notifications=False)
                dm = DownloadManager(db, cfg)
                try:
                    # 4. Effective chunks: dynamic (no static blacklist), Debrid hints, domain boundaries
                    self.assertEqual(dm._effective_chunks_for_item("https://workupload.com/file/abc", "https://fs1.workupload.com/abc", "workupload", 8), 8)
                    self.assertEqual(dm._effective_chunks_for_item("https://dailyuploads.net/xzmnm3c5gkxr", "https://s1.dailyuploads.net/d/file.zip", "dailyuploads", 8), 8)
                    self.assertEqual(dm._effective_chunks_for_item("https://org.today/file.zip", "https://org.today/file.zip", "", 8), 8)
                    self.assertEqual(dm._effective_chunks_for_item("https://rapidgator.net/file/1", "https://dl2.debrid.link/d/1", "rapidgator", 8), 8)
                    self.assertEqual(dm._effective_chunks_for_item("https://rapidgator.net/file/1", "https://cdn.tb-cdn.net/d/1", "rapidgator", 8), 8)

                    # 5. Adaptive step-down: 8 -> 4 -> 2 succeeds in 2-chunk mode without poisoning to 1
                    it_step = DownloadItem(
                        url=f"http://127.0.0.1:{port}/max2",
                        filename="max2.bin",
                        save_dir=tmp,
                        total_bytes=len(payload),
                        supports_range=True,
                        auto_extract=False,
                    )
                    dm.enqueue_items([it_step])
                    deadline = time.monotonic() + 10.0
                    snap_step = None
                    while time.monotonic() < deadline:
                        s = next(d for d in dm.get_snapshot()["downloads"] if d["id"] == it_step.id)
                        if s["status"] == "completed":
                            snap_step = s
                            break
                        self.assertNotEqual(s["status"], "failed", f"Step-down failed: {s['error']}")
                        time.sleep(0.05)
                    self.assertIsNotNone(snap_step)
                    self.assertEqual(len(snap_step["chunks"]), 2)
                    self.assertEqual(hashlib.sha256((Path(tmp) / "max2.bin").read_bytes()).hexdigest(), expected_sha)
                    self.assertNotIn("127.0.0.1", dm._single_conn_hosts)
                    self.assertEqual(dm._get_runtime_host_cap(("127.0.0.1",)), 2)

                    # 6. Runtime host cap TTL expires cleanly (restoring full chunks)
                    dm._record_runtime_host_cap(("expire-test.example",), 1, ttl=1.0)
                    self.assertIn("expire-test.example", dm._single_conn_hosts)
                    self.assertEqual(dm._get_runtime_host_cap(("expire-test.example",)), 1)
                    with dm._lock:
                        dm._host_chunk_caps["expire-test.example"] = (1, time.monotonic() - 1.0)
                    self.assertIsNone(dm._get_runtime_host_cap(("expire-test.example",)))
                    self.assertNotIn("expire-test.example", dm._single_conn_hosts)

                    # Clear 127.0.0.1 cap before expired-URL and premium tests
                    with dm._lock:
                        dm._host_chunk_caps.clear()
                        dm._single_conn_hosts.clear()

                    # 7. Expired CDN URL (403) refreshes without stepping down or poisoning host caps
                    fresh_item = GrabbedItem(
                        url="https://gofile.io/d/demo123",
                        resolved_url=f"http://127.0.0.1:{port}/fresh",
                        filename="refreshed.bin",
                        package_name="GoFile",
                        size_bytes=len(payload),
                        supports_range=True,
                        status="ready",
                    )
                    it_exp = DownloadItem(
                        url="https://gofile.io/d/demo123",
                        resolved_url=f"http://127.0.0.1:{port}/expired",
                        filename="refreshed.bin",
                        save_dir=tmp,
                        total_bytes=len(payload),
                        supports_range=True,
                        host_key="gofile",
                        extra_headers={"Cookie": "accountToken=tok"},
                        auto_extract=False,
                    )
                    with patch("aether_dl.downloader.resolve_file_host", return_value=[fresh_item]):
                        dm.enqueue_items([it_exp])
                        deadline = time.monotonic() + 10.0
                        snap_exp = None
                        while time.monotonic() < deadline:
                            s = next(d for d in dm.get_snapshot()["downloads"] if d["id"] == it_exp.id)
                            if s["status"] == "completed":
                                snap_exp = s
                                break
                            self.assertNotEqual(s["status"], "failed", f"Refresh failed: {s['error']}")
                            time.sleep(0.05)
                    self.assertIsNotNone(snap_exp)
                    self.assertEqual(len(snap_exp["chunks"]), 8)
                    self.assertIsNone(dm._get_runtime_host_cap(("gofile", "127.0.0.1")))
                    self.assertEqual(hashlib.sha256((Path(tmp) / "refreshed.bin").read_bytes()).hexdigest(), expected_sha)

                    # 8. premium_multi_chunk probes Captured item with supports_range=False & downloads multi-chunk
                    dm.update_settings(
                        AppSettings(
                            download_dir=tmp,
                            chunks_per_download=4,
                            premium_multi_chunk=True,
                            auto_extract=False,
                            notifications=False,
                        )
                    )
                    it_prem = DownloadItem(
                        url="https://rapidgator.net/file/999/prem.bin",
                        resolved_url=f"http://127.0.0.1:{port}/premium-cap",
                        filename="prem.bin",
                        save_dir=tmp,
                        quality_label="Captured",
                        supports_range=False,
                        total_bytes=0,
                        host_key="rapidgator",
                        extra_headers={"Cookie": "user__=paid"},
                        auto_extract=False,
                    )
                    dm.enqueue_items([it_prem])
                    deadline = time.monotonic() + 10.0
                    snap_prem = None
                    while time.monotonic() < deadline:
                        s = next(d for d in dm.get_snapshot()["downloads"] if d["id"] == it_prem.id)
                        if s["status"] == "completed":
                            snap_prem = s
                            break
                        self.assertNotEqual(s["status"], "failed", f"Premium download failed: {s['error']}")
                        time.sleep(0.05)
                    self.assertIsNotNone(snap_prem)
                    self.assertEqual(len(snap_prem["chunks"]), 4)
                    self.assertEqual(hashlib.sha256((Path(tmp) / "prem.bin").read_bytes()).hexdigest(), expected_sha)

                    # 9. Re-download of Captured filehost resets quality_label to Direct
                    win = MagicMock()
                    win.settings = dm.settings
                    br = Bridge(win, db, dm, dm.settings)
                    with patch.object(dm, "enqueue_items") as enq_mock:
                        br._execute_action("download_redownload", {"id": it_prem.id})
                        self.assertEqual(enq_mock.call_count, 1)
                        re_item = enq_mock.call_args[0][0][0]
                        self.assertEqual(re_item.quality_label, "Direct")

                    # 10. yt-dlp sets concurrent_fragment_downloads for non-live media and omits for live
                    captured_ydl_opts: list[dict[str, object]] = []

                    class _FakeYdl:
                        def __init__(self, opts: dict[str, object]) -> None:
                            captured_ydl_opts.append(dict(opts))

                        def __enter__(self) -> "_FakeYdl":
                            return self

                        def __exit__(self, *args: object) -> bool:
                            return False

                        def extract_info(self, url: str, download: bool = True) -> dict[str, object]:
                            out = Path(tmp) / "vid_test.mp4"
                            out.write_bytes(b"video")
                            return {"_filename": str(out)}

                        def prepare_filename(self, info: dict[str, object]) -> str:
                            return str(info["_filename"])

                    it_vod = DownloadItem(
                        url="https://example.com/watch?v=1",
                        filename="vid_test.mp4",
                        save_dir=tmp,
                        engine="ytdlp",
                        is_live=False,
                        auto_extract=False,
                    )
                    it_live = DownloadItem(
                        url="https://example.com/live/1",
                        filename="live_test.mp4",
                        save_dir=tmp,
                        engine="ytdlp",
                        is_live=True,
                        auto_extract=False,
                    )
                    with dm._lock:
                        dm._items[it_vod.id] = it_vod
                        dm._items[it_live.id] = it_live
                    with patch("aether_dl.downloader.yt_dlp") as mock_ydl_mod:
                        mock_ydl_mod.YoutubeDL = _FakeYdl
                        dm._download_ytdlp(it_vod.id, threading.Event(), threading.Event())
                        dm._download_ytdlp(it_live.id, threading.Event(), threading.Event())
                    self.assertEqual(captured_ydl_opts[0].get("concurrent_fragment_downloads"), 4)
                    self.assertNotIn("concurrent_fragment_downloads", captured_ydl_opts[1])
                finally:
                    dm.shutdown()
                    db.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_v135_stream_first_dynamic_splitting_and_work_stealing(self) -> None:
        """Verify v1.3.5 Stream-First Dynamic Splitting & Work-Stealing:
        1. DailyUploads-style Captured URL (no Accept-Ranges, HEAD=404) dynamically splits to 4 chunks with 0 HEADs.
        2. Strict 1-conn host rejecting Connection 1 with 503 completes uninterrupted on Connection 0 & caches cap=1.
        3. Non-Range host returning 200 OK to Connection 1 completes cleanly on Connection 0 without corruption.
        4. Host enforcing live limit_conn=2 with 8 requested chunks settles via work-stealing (no restart, cap=2).
        5. Hostile server dropping Connection 0 when Connection 1 probes seamlessly recovers via single-stream fallback.
        6. Pre-intercept matches IP-based XFS storage nodes & split archives; Pause/Resume works after dynamic split."""
        import hashlib
        import http.server
        import socketserver
        from aether_dl.web_capture import is_preintercept_download_url, should_keep_browser_stream

        # Pre-intercept coverage for DailyUploads / XFS IP storage nodes & split archives
        self.assertTrue(
            is_preintercept_download_url(
                "https://185.107.56.12:183/d/abc123tok/MyArchive.rar",
                "https://dailyuploads.net/xzmnm3c5gkxr",
            )
        )
        self.assertTrue(
            is_preintercept_download_url(
                "https://s12.dailyuploads.net/d/abc123tok/Game.7z.001",
                "https://dailyuploads.net/xzmnm3c5gkxr",
            )
        )
        self.assertFalse(
            should_keep_browser_stream(
                "https://dailyuploads.net/xzmnm3c5gkxr",
                "https://s12.dailyuploads.net/d/abc123tok/Game.7z.001",
            )
        )
        self.assertTrue(
            should_keep_browser_stream(
                "https://rapidgator.net/file/123",
                "https://pr1.rapidgator.net/dl/123",
            )
        )

        payload = os.urandom(1_600_000)
        expected_sha = hashlib.sha256(payload).hexdigest()
        stats = {
            "heads": 0,
            "strict_conn0_gets": 0,
            "limit2_active": 0,
            "limit2_max_seen": 0,
            "limit2_503s": 0,
            "hostile_dropped": False,
        }
        slock = threading.Lock()

        class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        class _V135Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_HEAD(self) -> None:  # noqa: N802
                with slock:
                    stats["heads"] += 1
                self.send_response(404)
                self.end_headers()

            def do_GET(self) -> None:  # noqa: N802
                rng = self.headers.get("Range") or ""

                # 1. DailyUploads-like host: omits Accept-Ranges on 200, supports 206 on Range
                if self.path == "/dailyuploads":
                    if rng.startswith("bytes="):
                        s_str, e_str = rng.replace("bytes=", "").strip().split("-", 1)
                        start = int(s_str) if s_str else 0
                        end = min(int(e_str) if e_str else len(payload) - 1, len(payload) - 1)
                        body = payload[start : end + 1]
                        self.send_response(206)
                        self.send_header("Content-Type", "application/octet-stream")
                        self.send_header("Content-Range", f"bytes {start}-{end}/{len(payload)}")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Disposition", 'attachment; filename="DailyRelease.rar"')
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    for off in range(0, len(payload), 65536):
                        try:
                            self.wfile.write(payload[off : off + 65536])
                        except OSError:
                            return
                    return

                # 2. Strict 1-connection host: Conn 0 works, any Range probe gets 503
                if self.path == "/strict-1conn":
                    if rng.startswith("bytes="):
                        self.send_response(503)
                        self.end_headers()
                        return
                    with slock:
                        stats["strict_conn0_gets"] += 1
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return

                # 3. Server ignoring Range completely (returns 200 OK even with Range header)
                if self.path == "/ignore-range":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    for off in range(0, len(payload), 65536):
                        try:
                            self.wfile.write(payload[off : off + 65536])
                        except OSError:
                            return
                    return

                # 4. Live limit_conn=2 server (allows max 2 concurrent connections, 503 on 3rd+)
                if self.path == "/limit2":
                    with slock:
                        if stats["limit2_active"] >= 2:
                            stats["limit2_503s"] += 1
                            rejected = True
                        else:
                            stats["limit2_active"] += 1
                            stats["limit2_max_seen"] = max(stats["limit2_max_seen"], stats["limit2_active"])
                            rejected = False
                    if rejected:
                        self.send_response(503)
                        self.end_headers()
                        return
                    try:
                        if rng.startswith("bytes="):
                            s_str, e_str = rng.replace("bytes=", "").strip().split("-", 1)
                            start = int(s_str) if s_str else 0
                            end = min(int(e_str) if e_str else len(payload) - 1, len(payload) - 1)
                            body = payload[start : end + 1]
                            self.send_response(206)
                            self.send_header("Content-Type", "application/octet-stream")
                            self.send_header("Accept-Ranges", "bytes")
                            self.send_header("Content-Range", f"bytes {start}-{end}/{len(payload)}")
                            self.send_header("Content-Length", str(len(body)))
                            self.end_headers()
                            for off in range(0, len(body), 65536):
                                try:
                                    self.wfile.write(body[off : off + 65536])
                                    time.sleep(0.008)
                                except OSError:
                                    break
                        else:
                            self.send_response(200)
                            self.send_header("Content-Type", "application/octet-stream")
                            self.send_header("Accept-Ranges", "bytes")
                            self.send_header("Content-Length", str(len(payload)))
                            self.end_headers()
                            for off in range(0, len(payload), 65536):
                                try:
                                    self.wfile.write(payload[off : off + 65536])
                                    time.sleep(0.008)
                                except OSError:
                                    break
                    finally:
                        with slock:
                            stats["limit2_active"] -= 1
                    return

                # 5. Hostile server: drops Conn 0 mid-stream on first attempt when Conn 1 probes 503
                if self.path == "/hostile-drop":
                    if rng.startswith("bytes="):
                        self.send_response(503)
                        self.end_headers()
                        return
                    with slock:
                        drop_now = not stats["hostile_dropped"]
                        if drop_now:
                            stats["hostile_dropped"] = True
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    if drop_now:
                        self.wfile.write(payload[:131072])
                        self.wfile.flush()
                        return  # Abruptly truncate stream!
                    self.wfile.write(payload)
                    return

                # 6. Slow multi-chunk stream for mid-transfer pause/resume test
                if self.path == "/slow-split":
                    if rng.startswith("bytes="):
                        s_str, e_str = rng.replace("bytes=", "").strip().split("-", 1)
                        start = int(s_str) if s_str else 0
                        end = min(int(e_str) if e_str else len(payload) - 1, len(payload) - 1)
                        body = payload[start : end + 1]
                        self.send_response(206)
                        self.send_header("Content-Type", "application/octet-stream")
                        self.send_header("Content-Range", f"bytes {start}-{end}/{len(payload)}")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        for off in range(0, len(body), 65536):
                            try:
                                self.wfile.write(body[off : off + 65536])
                                time.sleep(0.015)
                            except OSError:
                                return
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    for off in range(0, len(payload), 65536):
                        try:
                            self.wfile.write(payload[off : off + 65536])
                            time.sleep(0.015)
                        except OSError:
                            return
                    return

                self.send_response(404)
                self.end_headers()

        srv = _ThreadedHTTPServer(("127.0.0.1", 0), _V135Handler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                db = Database(Path(tmp) / "v135.db")
                cfg = AppSettings(download_dir=tmp, chunks_per_download=4, auto_extract=False, notifications=False)
                dm = DownloadManager(db, cfg)
                try:
                    def _wait_done(item_id: str, timeout: float = 15.0) -> dict:
                        dl = time.monotonic() + timeout
                        while time.monotonic() < dl:
                            row = next(d for d in dm.get_snapshot()["downloads"] if d["id"] == item_id)
                            if row["status"] == "completed":
                                return row
                            self.assertNotEqual(row["status"], "failed", f"Item failed: {row['error']}")
                            time.sleep(0.04)
                        self.fail(f"Timed out waiting for {item_id}")

                    # Case 1: DailyUploads Captured item dynamically splits to 4 chunks with 0 HEAD requests & Content-Disposition rename
                    it_du = DownloadItem(
                        url="https://dailyuploads.net/xzmnm3c5gkxr",
                        resolved_url=f"http://127.0.0.1:{port}/dailyuploads",
                        filename="capture_download",
                        save_dir=tmp,
                        quality_label="Captured",
                        supports_range=False,
                        total_bytes=0,
                        auto_extract=False,
                    )
                    dm.enqueue_items([it_du])
                    snap_du = _wait_done(it_du.id)
                    self.assertEqual(stats["heads"], 0)
                    self.assertEqual(snap_du["filename"], "DailyRelease.rar")
                    self.assertEqual(len(snap_du["chunks"]), 4)
                    self.assertEqual(hashlib.sha256((Path(tmp) / "DailyRelease.rar").read_bytes()).hexdigest(), expected_sha)

                    # Case 2: Strict 1-connection host completes uninterrupted on Conn 0 & caches cap=1
                    it_s1 = DownloadItem(
                        url=f"http://127.0.0.1:{port}/strict-1conn",
                        filename="strict1.bin",
                        save_dir=tmp,
                        supports_range=False,
                        total_bytes=0,
                        auto_extract=False,
                    )
                    dm.enqueue_items([it_s1])
                    snap_s1 = _wait_done(it_s1.id)
                    self.assertEqual(stats["strict_conn0_gets"], 1)
                    self.assertEqual(snap_s1["chunks"], [])
                    self.assertEqual(dm._get_runtime_host_cap(("127.0.0.1",)), 1)
                    self.assertEqual(hashlib.sha256((Path(tmp) / "strict1.bin").read_bytes()).hexdigest(), expected_sha)

                    # Clear cap for Case 3
                    with dm._lock:
                        dm._host_chunk_caps.clear()
                        dm._single_conn_hosts.clear()

                    # Case 3: Server ignoring Range completes cleanly on Conn 0 without corruption
                    it_ign = DownloadItem(
                        url=f"http://127.0.0.1:{port}/ignore-range",
                        filename="ignore_range.bin",
                        save_dir=tmp,
                        supports_range=False,
                        total_bytes=0,
                        auto_extract=False,
                    )
                    dm.enqueue_items([it_ign])
                    snap_ign = _wait_done(it_ign.id)
                    self.assertEqual(snap_ign["chunks"], [])
                    self.assertEqual(dm._get_runtime_host_cap(("127.0.0.1",)), 1)
                    self.assertEqual(hashlib.sha256((Path(tmp) / "ignore_range.bin").read_bytes()).hexdigest(), expected_sha)

                    # Clear cap & test Case 4: live limit_conn=2 with 8 requested chunks (work-stealing!)
                    with dm._lock:
                        dm._host_chunk_caps.clear()
                        dm._single_conn_hosts.clear()
                    dm.update_settings(
                        AppSettings(download_dir=tmp, chunks_per_download=8, auto_extract=False, notifications=False)
                    )
                    it_lim2 = DownloadItem(
                        url=f"http://127.0.0.1:{port}/limit2",
                        filename="limit2_mc.bin",
                        save_dir=tmp,
                        supports_range=True,
                        total_bytes=len(payload),
                        auto_extract=False,
                    )
                    dm.enqueue_items([it_lim2])
                    snap_lim2 = _wait_done(it_lim2.id)
                    self.assertGreater(stats["limit2_503s"], 0)
                    self.assertEqual(stats["limit2_max_seen"], 2)
                    self.assertEqual(len(snap_lim2["chunks"]), 8)
                    self.assertEqual(dm._get_runtime_host_cap(("127.0.0.1",)), 2)
                    self.assertNotIn("127.0.0.1", dm._single_conn_hosts)
                    self.assertEqual(hashlib.sha256((Path(tmp) / "limit2_mc.bin").read_bytes()).hexdigest(), expected_sha)

                    # Clear cap & test Case 5: Hostile drop on Conn 0 seamlessly recovers on single-stream
                    with dm._lock:
                        dm._host_chunk_caps.clear()
                        dm._single_conn_hosts.clear()
                    it_hos = DownloadItem(
                        url=f"http://127.0.0.1:{port}/hostile-drop",
                        filename="hostile.bin",
                        save_dir=tmp,
                        supports_range=False,
                        total_bytes=0,
                        auto_extract=False,
                    )
                    dm.enqueue_items([it_hos])
                    _wait_done(it_hos.id)
                    self.assertTrue(stats["hostile_dropped"])
                    self.assertEqual(hashlib.sha256((Path(tmp) / "hostile.bin").read_bytes()).hexdigest(), expected_sha)

                    # Clear cap & test Case 6: Pause/Resume mid-transfer after Stream-First dynamic split
                    with dm._lock:
                        dm._host_chunk_caps.clear()
                        dm._single_conn_hosts.clear()
                    dm.update_settings(
                        AppSettings(
                            download_dir=tmp,
                            chunks_per_download=4,
                            speed_limit_kbps=1200,
                            auto_extract=False,
                            notifications=False,
                        )
                    )
                    it_pr = DownloadItem(
                        url=f"http://127.0.0.1:{port}/slow-split",
                        filename="slow_split.bin",
                        save_dir=tmp,
                        supports_range=False,
                        total_bytes=0,
                        auto_extract=False,
                    )
                    dm.enqueue_items([it_pr])
                    dl_wait = time.monotonic() + 5.0
                    while time.monotonic() < dl_wait:
                        row_pr = next(d for d in dm.get_snapshot()["downloads"] if d["id"] == it_pr.id)
                        if len(row_pr.get("chunks") or []) >= 2 and row_pr["downloaded_bytes"] > 100_000:
                            break
                        time.sleep(0.02)
                    dm.pause(it_pr.id)
                    time.sleep(0.3)
                    paused_row = next(d for d in dm.get_snapshot()["downloads"] if d["id"] == it_pr.id)
                    self.assertEqual(paused_row["status"], "paused")
                    self.assertGreaterEqual(len(paused_row["chunks"]), 2)
                    dm.update_settings(
                        AppSettings(
                            download_dir=tmp,
                            chunks_per_download=4,
                            speed_limit_kbps=0,
                            auto_extract=False,
                            notifications=False,
                        )
                    )
                    dm.resume(it_pr.id)
                    snap_pr = _wait_done(it_pr.id)
                    self.assertEqual(hashlib.sha256((Path(tmp) / "slow_split.bin").read_bytes()).hexdigest(), expected_sha)
                    self.assertGreaterEqual(len(snap_pr["chunks"]), 2)

                    # Clear cap & test Case 7: Stream-First dynamic split + live limit_conn=2 work-stealing end-to-end
                    with dm._lock:
                        dm._host_chunk_caps.clear()
                        dm._single_conn_hosts.clear()
                    with slock:
                        stats["limit2_503s"] = 0
                        stats["limit2_max_seen"] = 0
                    dm.update_settings(
                        AppSettings(download_dir=tmp, chunks_per_download=6, auto_extract=False, notifications=False)
                    )
                    it_sf_lim2 = DownloadItem(
                        url="https://usersdrive.com/demo123456.html",
                        resolved_url=f"http://127.0.0.1:{port}/limit2",
                        filename="sf_limit2.bin",
                        save_dir=tmp,
                        quality_label="Captured",
                        supports_range=False,
                        total_bytes=0,
                        auto_extract=False,
                    )
                    dm.enqueue_items([it_sf_lim2])
                    snap_sf_lim2 = _wait_done(it_sf_lim2.id)
                    self.assertGreater(stats["limit2_503s"], 0)
                    self.assertEqual(stats["limit2_max_seen"], 2)
                    self.assertGreaterEqual(len(snap_sf_lim2["chunks"]), 2)
                    self.assertEqual(dm._get_runtime_host_cap(("127.0.0.1",)), 2)
                    self.assertEqual(hashlib.sha256((Path(tmp) / "sf_limit2.bin").read_bytes()).hexdigest(), expected_sha)
                finally:
                    dm.shutdown()
                    db.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_v140_full_codebase_audit_fixes(self) -> None:
        """Verify v1.4.0 audit fixes across Core HTTP/MEGA/Archives/Quotas, BitTorrent, Capture/Resolvers/Debrid/Cookies, and UI/Packaging."""
        import base64
        import inspect
        import struct
        import subprocess
        from unittest.mock import MagicMock, patch
        from aether_dl import cookies as ck_mod
        from aether_dl import debrid as debrid_mod
        from aether_dl import downloader as dl_mod
        from aether_dl import host_resolvers as hr_mod
        from aether_dl import link_analyzer as la_mod
        from aether_dl import mega_engine as mega_mod
        from aether_dl import net_utils as nu_mod
        from aether_dl import platform_utils as pu_mod
        from aether_dl import quotas as q_mod
        from aether_dl import torrent_engine as te_mod
        from aether_dl import web_capture as wc_mod
        from aether_dl.database import Database
        from aether_dl.models import AppSettings, DownloadItem, GrabbedItem

        # 1. MEGA module has `time` imported & preserves literal %xx filenames on decoded names
        self.assertTrue(hasattr(mega_mod, "time"))
        self.assertIn("unquote_name=False", inspect.getsource(mega_mod.resolve_mega_url))

        # 2. Folder-first encrypted ZIP & old-style .r00 archive recognition
        dir_lfh = (
            b"PK\x03\x04"
            + struct.pack("<HHHHHIIIHH", 20, 0x0000, 0, 0, 0, 0, 0, 0, 4, 0)
            + b"dir/"
        )
        enc_file_lfh = (
            b"PK\x03\x04"
            + struct.pack("<HHHHHIIIHH", 20, 0x0001, 0, 0, 0, 0, 0, 0, 5, 0)
            + b"a.txt"
        )
        self.assertTrue(dl_mod.detect_archive_encryption(dir_lfh + enc_file_lfh))
        self.assertTrue(dl_mod._is_extractable_archive_name("movie.r00"))

        # 3. DownloadItem.to_dict(for_ui=True) strips torrent-b64:// & extra_headers; GrabbedItem strips torrent-b64://
        big_t = DownloadItem(
            url="magnet:?xt=urn:btih:" + "a" * 40,
            filename="demo.iso",
            save_dir="/tmp",
            resolved_url="torrent-b64://" + ("A" * 5000),
            extra_headers={"Cookie": "secret=1"},
            engine="torrent",
        )
        ui_d = big_t.to_dict(for_ui=True)
        full_d = big_t.to_dict(for_ui=False)
        self.assertEqual(ui_d["resolved_url"], "")
        self.assertEqual(ui_d["extra_headers"], {})
        self.assertTrue(full_d["resolved_url"].startswith("torrent-b64://"))
        self.assertEqual(full_d["extra_headers"]["Cookie"], "secret=1")

        big_g = GrabbedItem(
            url="demo.torrent",
            filename="demo.iso",
            resolved_url="torrent-b64://" + ("B" * 5000),
            engine="torrent",
        )
        self.assertEqual(big_g.to_dict(for_ui=True)["resolved_url"], "")
        self.assertTrue(big_g.to_dict(for_ui=False)["resolved_url"].startswith("torrent-b64://"))

        # 4. SQLite indexed rolling quota totals & QuotaTracker generation counter race safety
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "v140.db")
            try:
                qt = q_mod.QuotaTracker(db)
                qt.record_transfer("mega", 1024 * 1024)
                qt.record_transfer("pixeldrain", 2 * 1024 * 1024)
                totals = db.get_rolling_quota_totals({"mega": 3600, "pixeldrain": 86400})
                self.assertEqual(totals["mega"], 1024 * 1024)
                self.assertEqual(totals["pixeldrain"], 2 * 1024 * 1024)
                gen_before = qt._cache_gen
                qt.set_cooldown("mega", 60.0, reason="HTTP 509")
                self.assertGreater(qt._cache_gen, gen_before)

                # 5. retry() preserves downloaded_bytes when .aetherpart exists on disk
                part_file = Path(tmp) / "resume_me.bin.aetherpart"
                part_file.write_bytes(b"x" * 4096)
                dm = dl_mod.DownloadManager(db, AppSettings(download_dir=tmp, notifications=False))
                try:
                    it_fail = DownloadItem(
                        url="https://example.invalid/resume_me.bin",
                        filename="resume_me.bin",
                        save_dir=tmp,
                        downloaded_bytes=4096,
                        total_bytes=8192,
                        status="failed",
                    )
                    dm._items[it_fail.id] = it_fail
                    dm.retry(it_fail.id)
                    self.assertEqual(dm._items[it_fail.id].downloaded_bytes, 4096)

                    # 6. Multi-part volume 1 finder excludes finishing item & supports .rar + .r00
                    (Path(tmp) / "release.rar").write_bytes(b"Rar!")
                    (Path(tmp) / "release.r00").write_bytes(b"part")
                    it_fin = DownloadItem(
                        url="https://example.invalid/release.r00",
                        filename="release.r00",
                        save_dir=tmp,
                        status="downloading",
                    )
                    dm._items[it_fin.id] = it_fin
                    v1 = dm._find_ready_multipart_volume1(Path(tmp) / "release.r00", exclude_download_id=it_fin.id)
                    self.assertEqual(v1, Path(tmp) / "release.rar")

                    # 7. Disk-backed torrent-file:// offloading & infohash dedup on enqueue_items
                    t_raw = te_mod._bencode_raw(
                        {
                            b"announce": b"udp://tracker.opentrackr.org:1337/announce",
                            b"info": {
                                b"name": b"Ubuntu.iso",
                                b"piece length": 65536,
                                b"pieces": b"\x07" * 20,
                                b"length": 65536,
                            },
                        }
                    )
                    t_b64 = base64.b64encode(t_raw).decode("ascii")
                    with patch.dict(os.environ, {"XDG_DATA_HOME": tmp, "LOCALAPPDATA": tmp}):
                        t_it1 = DownloadItem(
                            url="Ubuntu.torrent",
                            resolved_url=f"torrent-b64://{t_b64}",
                            filename="Ubuntu.iso",
                            save_dir=tmp,
                            engine="torrent",
                            status="paused",
                        )
                        dm.enqueue_items([t_it1])
                        self.assertTrue(t_it1.resolved_url.startswith("torrent-file://"))
                        self.assertEqual(te_mod.load_torrent_b64_from_resolved(t_it1.resolved_url), t_b64)
                        # Enqueuing same infohash as magnet deduplicates instead of creating a second row
                        ih = te_mod.parse_torrent_bytes(t_raw)["info_hash"]
                        t_it2 = DownloadItem(
                            url=f"magnet:?xt=urn:btih:{ih}",
                            resolved_url=f"magnet:?xt=urn:btih:{ih}",
                            filename="Ubuntu.iso",
                            save_dir=tmp,
                            engine="torrent",
                            status="queued",
                        )
                        res_enq = dm.enqueue_items([t_it2])
                        self.assertEqual(res_enq[0].id, t_it1.id)
                        self.assertNotIn(t_it2.id, dm._items)
                finally:
                    dm.shutdown()
            finally:
                db.close()

        # 8. BitTorrent PR_SET_PDEATHSIG disabled, failed-start does not brick daemon, rTorrent rmtree guard, stall backoff
        self.assertIsNone(te_mod._linux_pdeathsig_preexec())
        a2 = te_mod.Aria2RpcManager()
        a2._cleanup_failed_start()
        self.assertFalse(a2._closed)

        # Exponential stall reannounce backoff (15s initial -> 20s -> 40s -> 80s... and peer-recovery reset)
        mtimes: dict[str, tuple[Any, ...]] = {"g1": (0.0, 0.0)}
        with patch("aether_dl.torrent_engine.time.monotonic", return_value=20.0):
            self.assertTrue(te_mod._should_trigger_stall_reannounce(mtimes, "g1", 0, 0))
        with patch("aether_dl.torrent_engine.time.monotonic", return_value=35.0):
            self.assertFalse(te_mod._should_trigger_stall_reannounce(mtimes, "g1", 0, 0))  # needs 20s after 1st retry
        with patch("aether_dl.torrent_engine.time.monotonic", return_value=41.0):
            self.assertTrue(te_mod._should_trigger_stall_reannounce(mtimes, "g1", 0, 0))
        with patch("aether_dl.torrent_engine.time.monotonic", return_value=70.0):
            self.assertFalse(te_mod._should_trigger_stall_reannounce(mtimes, "g1", 0, 0))  # needs 40s after 2nd retry
        with patch("aether_dl.torrent_engine.time.monotonic", return_value=82.0):
            self.assertTrue(te_mod._should_trigger_stall_reannounce(mtimes, "g1", 0, 0))

        # Private tracker alphanumeric passkey detection
        self.assertTrue(te_mod._looks_like_private_magnet(["https://tracker.priv.example/aB12cD34eF56gH78iJ90kL12mN/announce"]))
        self.assertFalse(te_mod._looks_like_private_magnet(["https://tracker.opentrackr.org:1337/announce"]))

        # rTorrent remove(delete_files=True) MUST NOT delete save_dir when base_path == directory or is_meta == 1
        with tempfile.TemporaryDirectory() as tmp_rt:
            save_root = Path(tmp_rt) / "Downloads"
            save_root.mkdir()
            sentinel = save_root / "keep_me.txt"
            sentinel.write_text("safe", encoding="utf-8")
            rt = te_mod.RtorrentSessionManager()
            with patch.object(rt, "_scgi_call", side_effect=[0, str(save_root), str(save_root), 0, 0]):
                rt.remove("A" * 40, delete_files=True)
            self.assertTrue(sentinel.exists())

        # 9. Resolvers, LinkAnalyzer, Debrid, Cookies, Capture & Platform fixes
        # GitHub /releases/download/<tag>/<asset> must NOT redirect to /releases/latest
        with patch.object(hr_mod, "_resolve_generic_direct", return_value=[]) as mock_gd:
            hr_mod._resolve_github("https://github.com/org/repo/releases/download/v1.0.0/app.tar.gz")
            mock_gd.assert_called_once()

        # Modrinth /version/<id> fetches that specific version directly
        fake_ver_resp = MagicMock(status_code=200)
        fake_ver_resp.json.return_value = {
            "files": [{"primary": True, "url": "https://cdn.modrinth.com/mod-1.0.jar", "filename": "mod-1.0.jar", "size": 1234}]
        }
        with patch("aether_dl.host_resolvers.httpx.Client") as m_cli:
            m_cli.return_value.__enter__.return_value.get.return_value = fake_ver_resp
            mod_items = hr_mod._resolve_modrinth("https://modrinth.com/mod/sodium/version/abc123")
            self.assertEqual(len(mod_items), 1)
            self.assertEqual(mod_items[0].filename, "mod-1.0.jar")
            self.assertIn("/v2/version/abc123", m_cli.return_value.__enter__.return_value.get.call_args[0][0])
        self.assertEqual(hr_mod._resolve_modrinth("https://modrinth.com/user/someone"), [])

        # l.facebook.com / out.reddit.com unwrap even though facebook.com / reddit.com are media hosts
        self.assertTrue(la_mod._should_check_query_redirect("https://l.facebook.com/l.php?u=https%3A%2F%2Fexample.com%2Ffile.zip"))
        self.assertTrue(la_mod._should_check_query_redirect("https://out.reddit.com/t3_abc?url=https%3A%2F%2Fexample.com%2Ffile.zip"))

        # clicknupload.click must NOT be blocked as an ad; OAuth redirects must NOT pre-intercept; empty-domain cookies skipped
        self.assertFalse(wc_mod.is_known_ad_url("https://clicknupload.click/abc123def"))
        self.assertFalse(
            wc_mod.is_preintercept_download_url(
                "https://auth.example.com/oauth/callback?client_id=123&token=secret",
                "https://host.example.com/file/1",
                is_redirect=True,
            )
        )
        self.assertEqual(
            wc_mod._cookie_header_for_url([{"domain": "", "name": "leak", "value": "1"}], "https://victim.example/"),
            "",
        )

        # Debrid secret redaction & katfile.cc
        self.assertTrue(debrid_mod.is_debrid_only_host("https://katfile.cc/abc/file.rar"))
        self.assertNotIn("SUPER_SECRET_KEY", debrid_mod._redact_secret("https://api?apikey=SUPER_SECRET_KEY failed", "SUPER_SECRET_KEY"))

        # Netscape cookie validator rejects plain JSON/prose
        with tempfile.TemporaryDirectory() as tmp_ck:
            bad_ck = Path(tmp_ck) / "not_cookies.json"
            bad_ck.write_text('{"foo": "bar"}\nhello world\n', encoding="utf-8")
            self.assertEqual(ck_mod._count_netscape(bad_ck), 0)

        # Platform utils checks ~/.deno/bin and expands ${HOME}
        self.assertIn(".deno", inspect.getsource(pu_mod.detect_js_runtimes))
        self.assertIn("${HOME}", inspect.getsource(pu_mod.xdg_download_dir))

        # 10. Frontend & packaging sanity checks
        root = Path(__file__).resolve().parents[1]
        app_js = (root / "aether_dl" / "ui" / "app.js").read_text(encoding="utf-8")
        styles_css = (root / "aether_dl" / "ui" / "styles.css").read_text(encoding="utf-8")
        build_sh = (root / "scripts" / "build-release.sh").read_text(encoding="utf-8")
        self.assertIn("ResizeObserver", app_js)
        self.assertIn("buildChunkStripHtml", app_js)
        self.assertIn("data-grab-start-one", app_js)
        self.assertIn("html.is-tiled .window-shell", styles_css)
        self.assertIn("REWRITE_SHEBANGS", build_sh)
        self.assertIn("set +o pipefail", build_sh)


if __name__ == "__main__":
    unittest.main()
