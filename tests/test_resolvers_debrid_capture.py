# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Resolvers, Debrid, Capture, Cookies, Updater, and Bridge tests using real httpx.Response / MockTransport."""

from __future__ import annotations

import http.cookiejar
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import httpx

import aether_dl.cookies as ck_mod
import aether_dl.debrid as debrid_mod
import aether_dl.host_resolvers as hr_mod
import aether_dl.link_analyzer as la_mod
import aether_dl.web_capture as wc_mod
from aether_dl.bridge import Bridge
from aether_dl.models import GrabbedItem
from tests.helpers import managed_download_manager


class _EmptyStream(httpx.SyncByteStream):
    def __iter__(self):
        return iter(())


class ResolversDebridCaptureTests(unittest.TestCase):
    def test_real_streaming_empty_body_httpx_response_never_raises_response_not_read(self) -> None:
        """Real streaming httpx.Response with 0-byte body (403/404/503) must NOT trigger httpx.ResponseNotRead."""
        def transport_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                404 if "notfound" in str(request.url) else 200,
                headers={"content-type": "text/html; charset=utf-8"},
                stream=_EmptyStream(),
            )

        with httpx.Client(transport=httpx.MockTransport(transport_handler)) as client:
            # Direct _read_bounded_text on a real un-read streaming response
            with client.stream("GET", "https://example.com/notfound") as resp:
                self.assertEqual(hr_mod._read_bounded_text(resp), "")
            # _fetch_html_or_direct on a real un-read streaming 404 response
            item, status, _u, text = hr_mod._fetch_html_or_direct(client, "https://example.com/notfound", "Test")
            self.assertIsNone(item)
            self.assertEqual(status, 404)
            self.assertEqual(text, "")

        # link_analyzer.scan_page_for_downloads on a real 0-byte 200 text/html streaming response
        orig_client_cls = httpx.Client

        def patched_client(*a: Any, **kw: Any) -> httpx.Client:
            kw["transport"] = httpx.MockTransport(transport_handler)
            return orig_client_cls(*a, **kw)

        with patch("aether_dl.link_analyzer.httpx.Client", side_effect=patched_client):
            found = la_mod._scrape_download_links("https://example.com/empty.html")
            self.assertEqual(found, [])

    def test_fuckingfast_cookie_isolation_and_export_client_cookies_security(self) -> None:
        """_resolve_fuckingfast must never export buzzheavier.com cookies; _export_client_cookies must reject
        domainless, expired, wrong-path, and Secure-over-HTTP cookies."""
        client = httpx.Client()
        try:
            jar = client.cookies.jar
            now = int(time.time())

            def _add_ck(name: str, val: str, domain: str, path: str = "/", secure: bool = False, expires: int | None = None) -> None:
                jar.set_cookie(
                    http.cookiejar.Cookie(
                        version=0, name=name, value=val,
                        port=None, port_specified=False,
                        domain=domain, domain_specified=bool(domain), domain_initial_dot=domain.startswith("."),
                        path=path, path_specified=True, secure=secure, expires=expires,
                        discard=False, comment=None, comment_url=None, rest={}, rfc2109=False,
                    )
                )

            _add_ck("ff_ok", "1", ".fuckingfast.co", path="/dl", secure=True, expires=now + 3600)
            _add_ck("ff_wrong_path", "2", ".fuckingfast.co", path="/admin", secure=False, expires=now + 3600)
            _add_ck("ff_expired", "3", ".fuckingfast.co", path="/", secure=False, expires=now - 10)
            _add_ck("buzz_secret", "4", ".buzzheavier.com", path="/", secure=False, expires=now + 3600)
            _add_ck("domainless_leak", "5", "", path="/", secure=False, expires=now + 3600)

            hdr_https = hr_mod._export_client_cookies(client, "https://fuckingfast.co/dl/abc", "fuckingfast.co")
            self.assertIn("ff_ok=1", hdr_https)
            self.assertNotIn("buzz_secret", hdr_https)
            self.assertNotIn("domainless_leak", hdr_https)
            self.assertNotIn("ff_expired", hdr_https)
            self.assertNotIn("ff_wrong_path", hdr_https)

            # Secure cookie must NOT be exported to plain http:// URL
            hdr_http = hr_mod._export_client_cookies(client, "http://fuckingfast.co/dl/abc", "fuckingfast.co")
            self.assertNotIn("ff_ok", hdr_http)

            # RFC 6265 path-segment boundary: path="/dl" must NOT leak to "/dl-public/abc"
            hdr_prefix_leak = hr_mod._export_client_cookies(client, "https://fuckingfast.co/dl-public/abc", "fuckingfast.co")
            self.assertNotIn("ff_ok", hdr_prefix_leak)

            # Empty/hostless URL with no extra_hosts must fail closed (export nothing!)
            self.assertEqual(hr_mod._export_client_cookies(client, "/relative/path"), "")
        finally:
            client.close()

        # Verify _resolve_fuckingfast passes fuckingfast.co (never buzzheavier.com)
        html = '<script>window.open("https://fuckingfast.co/dl/tok1")</script>'
        orig_client_cls = httpx.Client

        def ff_transport(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"content-type": "text/html", "set-cookie": "ff_tok=good; Domain=fuckingfast.co; Path=/"},
                content=html.encode("utf-8"),
            )

        def make_ff_client(*a: Any, **kw: Any) -> httpx.Client:
            kw["transport"] = httpx.MockTransport(ff_transport)
            cli = orig_client_cls(*a, **kw)
            cli.cookies.set("buzz_session", "SHOULD_NOT_LEAK", domain="buzzheavier.com", path="/")
            return cli

        seen_extra: dict[str, Any] = {}

        def fake_probe(url: str, extra_headers: dict[str, str] | None = None, **_kw: Any) -> dict[str, Any]:
            seen_extra.update(extra_headers or {})
            return {
                "status_code": 200, "is_html": False, "resolved_url": url,
                "filename": "archive.rar", "content_length": 1000, "supports_range": True, "content_type": "application/octet-stream",
            }

        with (
            patch("aether_dl.host_resolvers.httpx.Client", side_effect=make_ff_client),
            patch("aether_dl.host_resolvers.probe_http", side_effect=fake_probe),
        ):
            items = hr_mod._resolve_fuckingfast("https://fuckingfast.co/xyz")
            self.assertEqual(len(items), 1)
            self.assertNotIn("buzz_session", seen_extra.get("Cookie", ""))
            self.assertIn("ff_tok=good", seen_extra.get("Cookie", ""))

    def test_grabbed_item_to_dict_for_ui_strips_extra_headers(self) -> None:
        """GrabbedItem.to_dict(for_ui=True) must strip Cookie/Authorization extra_headers before sending to WebKit JS."""
        g = GrabbedItem(
            url="https://example.com/a.zip",
            filename="a.zip",
            extra_headers={"Cookie": "sid=topsecret", "Authorization": "Bearer xyz"},
        )
        self.assertEqual(g.to_dict(for_ui=True)["extra_headers"], {})
        self.assertEqual(g.to_dict(for_ui=False)["extra_headers"]["Cookie"], "sid=topsecret")

    def test_modrinth_version_number_fallback_and_no_silent_latest_fallback(self) -> None:
        """Modrinth /version/<version_number> must resolve via /v2/project/{slug}/version/{number} and never
        silently download the latest version when a requested version does not exist."""
        orig_client_cls = httpx.Client
        requested_paths: list[str] = []

        def mr_transport(request: httpx.Request) -> httpx.Response:
            requested_paths.append(request.url.path)
            if request.url.path == "/v2/version/mc1.21-0.5.11":
                return httpx.Response(404)
            if request.url.path == "/v2/project/sodium/version/mc1.21-0.5.11":
                return httpx.Response(
                    200,
                    json={"files": [{"primary": True, "url": "https://cdn.modrinth.com/sodium-0.5.11.jar", "filename": "sodium-0.5.11.jar", "size": 5000}]},
                )
            if request.url.path == "/v2/project/sodium/version":
                return httpx.Response(
                    200,
                    json=[{"files": [{"primary": True, "url": "https://cdn.modrinth.com/sodium-9.9.9.jar", "filename": "sodium-9.9.9.jar", "size": 9999}]}],
                )
            return httpx.Response(404)

        def make_cli(*a: Any, **kw: Any) -> httpx.Client:
            kw["transport"] = httpx.MockTransport(mr_transport)
            return orig_client_cls(*a, **kw)

        with patch("aether_dl.host_resolvers.httpx.Client", side_effect=make_cli):
            items = hr_mod._resolve_modrinth("https://modrinth.com/mod/sodium/version/mc1.21-0.5.11")
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0].status, "ready")
            self.assertEqual(items[0].filename, "sodium-0.5.11.jar")

            # Missing specific version must return error, NOT silently fall back to sodium-9.9.9.jar!
            missing = hr_mod._resolve_modrinth("https://modrinth.com/mod/sodium/version/does-not-exist")
            self.assertEqual(len(missing), 1)
            self.assertEqual(missing[0].status, "error")
            self.assertIn("does-not-exist", missing[0].error)

    def test_github_tag_no_double_encoding(self) -> None:
        """GitHub /releases/tag/<percent-encoded> must not double-encode %2B into %252B."""
        orig_client_cls = httpx.Client
        seen_urls: list[str] = []

        def gh_transport(request: httpx.Request) -> httpx.Response:
            seen_urls.append(str(request.url))
            return httpx.Response(
                200,
                json={"tag_name": "v1.0+build1", "assets": [{"name": "app.tar.gz", "browser_download_url": "https://github.com/o/r/releases/download/v1.0%2Bbuild1/app.tar.gz", "size": 100}]},
            )

        def make_cli(*a: Any, **kw: Any) -> httpx.Client:
            kw["transport"] = httpx.MockTransport(gh_transport)
            return orig_client_cls(*a, **kw)

        with patch("aether_dl.host_resolvers.httpx.Client", side_effect=make_cli):
            items = hr_mod._resolve_github("https://github.com/org/repo/releases/tag/v1.0%2Bbuild1")
            self.assertEqual(len(items), 1)
            self.assertIn("/releases/tags/v1.0%2Bbuild1", seen_urls[0])
            self.assertNotIn("%252B", seen_urls[0])

    def test_debrid_redact_secret_raw_and_urlencoded(self) -> None:
        """_redact_secret must redact raw, percent-encoded, and plus-encoded API keys in error messages."""
        secret = "abc+def/123=xyz"
        msg = f"Failed GET https://api.example/x?key=abc%2Bdef%2F123%3Dxyz&raw={secret}&plus=abc%2Bdef%2F123%3Dxyz"
        redacted = debrid_mod._redact_secret(msg, secret)
        self.assertNotIn(secret, redacted)
        self.assertNotIn("abc%2Bdef", redacted)
        self.assertGreaterEqual(redacted.count("[REDACTED]"), 2)

    def test_updater_bridge_error_does_not_emit_empty_packages_and_surfaces_restart_flag(self) -> None:
        """Bridge update_packages must NOT emit updates_checked on error dicts (without packages), and must
        reflect restart_recommended in the success toast."""
        with managed_download_manager() as (_tmp, db, cfg, mgr):
            win = MagicMock()
            bridge = Bridge(win, db, mgr, cfg)
            emitted: list[tuple[str, dict[str, Any]]] = []
            bridge.emit_event = lambda name, data: emitted.append((name, data))  # type: ignore[method-assign]

            # Error dict without 'packages' must NOT emit updates_checked!
            with patch("aether_dl.bridge.update_packages", return_value={"ok": False, "error": "Another update running"}):
                bridge._execute_action("update_packages", {"names": ["yt-dlp"]})
            self.assertFalse(any(ev == "updates_checked" for ev, _ in emitted))
            self.assertTrue(any(ev == "toast" and d["type"] == "error" for ev, d in emitted))

            # Success with restart_recommended=False must NOT claim a restart is required
            emitted.clear()
            with patch(
                "aether_dl.bridge.update_packages",
                return_value={"ok": True, "updated_names": ["yt-dlp"], "restart_recommended": False, "packages": []},
            ):
                bridge._execute_action("update_packages", {"names": ["yt-dlp"]})
            self.assertTrue(any(ev == "updates_checked" for ev, _ in emitted))
            toast_msg = next(d["message"] for ev, d in emitted if ev == "toast")
            self.assertIn("no restart needed", toast_msg.lower())

    def test_capture_probing_guard_session_seq_unwrap_popup_and_cookie_cleanup(self) -> None:
        """Verify Chromium close_window respects 'probing', canceled checks session_seq, best_name overrides
        'capture_download', _on_unwrapped_url dispatches off caller thread, WebKit unwrap popup blocks unlisted ads,
        and clear_capture_cookies preserves non-capture runs/ck-src-*.txt."""
        with managed_download_manager() as (tmp, db, cfg, mgr):
            win = MagicMock()
            bridge = Bridge(win, db, mgr, cfg)
            cm = wc_mod.ChromiumCaptureManager(bridge)

            # 1. close_window(force=False) must NOT close while a download is in 'probing' state
            cm._live_downloads["g1"] = {"handoff_mode": "probing", "cancelled": False, "session_seq": 1}
            cm._session_seq = 1
            with patch.object(cm, "_terminate_proc") as mock_term:
                cm.close_window(force=False)
                mock_term.assert_not_called()

            # 2. canceled event from an OLD session_seq must NOT close a newer verification session
            cm._live_downloads.clear()
            cm._session_seq = 2
            cm._live_downloads["old_g"] = {
                "handoff_mode": "browser",
                "cancelled": True,
                "session_seq": 1,
                "last_bytes": 0,
                "speed_window": [],
            }
            with patch.object(cm, "close_window") as mock_close:
                cm._on_cdp_event("Browser.downloadProgress", {"guid": "old_g", "state": "canceled"})
                time.sleep(0.05)
                mock_close.assert_not_called()

            # 3. _on_unwrapped_url dispatches _chromium.close_window on a background thread (not blocking GTK main thread)
            caller_tid = threading.get_ident()
            close_tids: list[int] = []
            csm = wc_mod.CaptureSessionManager(win, bridge)
            csm._chromium = MagicMock()
            csm._chromium.is_running.return_value = True
            ev_closed = threading.Event()
            csm._chromium.close_window.side_effect = lambda **kw: (close_tids.append(threading.get_ident()), ev_closed.set())
            with patch.object(bridge, "on_capture_unwrapped"):
                csm._on_unwrapped_url("https://gofile.io/d/abc123")
                self.assertTrue(ev_closed.wait(timeout=2.0))
            self.assertNotEqual(close_tids[0], caller_tid)

            # 4. WebKit _on_create_popup in unwrap_mode blocks unlisted popunder ads while allowing filehosts
            fake_wv_win = wc_mod.AetherCaptureWindow.__new__(wc_mod.AetherCaptureWindow)
            fake_wv_win._unwrap_mode = True
            fake_wv_win._origin_url = "https://shortener.example/step1"
            fake_wv_win._blocked_ads = 0
            fake_wv_win.blocked_lbl = MagicMock()
            fake_wv_win.webview = MagicMock()
            fake_wv_win.current_uri = lambda: "https://shortener.example/step1"  # type: ignore[method-assign]

            nav_ad = MagicMock()
            nav_ad.get_request.return_value.get_uri.return_value = "https://unlisted-shady-popunder.biz/offer"
            fake_wv_win._on_create_popup(None, nav_ad)
            fake_wv_win.webview.load_uri.assert_not_called()
            self.assertEqual(fake_wv_win._blocked_ads, 1)

            nav_fh = MagicMock()
            nav_fh.get_request.return_value.get_uri.return_value = "https://gofile.io/d/xyz999"
            fake_wv_win._on_create_popup(None, nav_fh)
            fake_wv_win.webview.load_uri.assert_called_once_with("https://gofile.io/d/xyz999")

        # 5. clear_capture_cookies() deletes ck-cap-*.txt but preserves non-capture runs/ck-src-*.txt
        with tempfile.TemporaryDirectory() as ctmp:
            with patch("aether_dl.cookies._cache_dir", return_value=Path(ctmp)):
                runs = Path(ctmp) / "runs"
                runs.mkdir()
                cap_file = runs / "ck-cap-chrome-111.txt"
                src_file = runs / "ck-src-chrome-222.txt"
                cap_file.write_text("# Netscape HTTP Cookie File\n", encoding="utf-8")
                src_file.write_text("# Netscape HTTP Cookie File\n", encoding="utf-8")
                ck_mod.clear_capture_cookies()
                self.assertFalse(cap_file.exists())
                self.assertTrue(src_file.exists())

    def test_extract_media_catalog_infers_height_and_avoids_audio_misclassification(self) -> None:
        """Progressive formats without height infer from resolution/format_note; heightless unknown formats are skipped."""
        info = {
            "duration": 60,
            "formats": [
                {"format_id": "p720", "ext": "mp4", "vcodec": None, "acodec": None, "resolution": "1280x720", "tbr": 1500},
                {"format_id": "p1080_60", "ext": "mp4", "vcodec": None, "acodec": None, "format_note": "1080p60 HDR", "tbr": 4500},
                {"format_id": "bad5digit", "ext": "mp4", "vcodec": None, "acodec": None, "format_note": "stream_12345p"},
                {"format_id": "mystery", "ext": "mp4", "vcodec": None, "acodec": None},
            ],
        }
        vids, auds = la_mod.extract_media_catalog(info)
        self.assertEqual(sorted(v["height"] for v in vids), [720, 1080])
        self.assertEqual(auds, [])

    def test_bridge_grabber_clear_generation_blocks_late_analyzer_insert(self) -> None:
        """If grabber_clear increments _grab_generation while analyze_url is in flight, stale items must never resurrect."""
        with managed_download_manager() as (_tmp, db, cfg, mgr):
            bridge = Bridge(MagicMock(), db, mgr, cfg)
            in_analyze = threading.Event()
            release_analyze = threading.Event()

            def slow_analyze(url: str, **_kw: Any) -> list[GrabbedItem]:
                in_analyze.set()
                release_analyze.wait(timeout=3.0)
                return [GrabbedItem(url=url, filename="late.zip", status="ready")]

            with patch("aether_dl.bridge.analyze_url", side_effect=slow_analyze):
                bridge.grab_links_from_text("https://example.com/late.zip", source="manual")
                self.assertTrue(in_analyze.wait(timeout=2.0))
                bridge._execute_action("grabber_clear", {})
                release_analyze.set()
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline:
                    with bridge._grab_lock:
                        if bridge._analyzing_count == 0:
                            break
                    time.sleep(0.02)
            with bridge._grab_lock:
                self.assertEqual(bridge._grabbed, [])

    def test_v150_preintercept_bypass_and_tightened_url_classifier(self) -> None:
        """Pre-intercept circuit breaker suppresses repeat pre-intercepts for 300s; root/API info paths are excluded."""
        from aether_dl import web_capture as wc

        test_url = "https://cdn-test.example.org/file/abc123/pack.zip"
        self.assertFalse(wc.is_preintercept_bypassed(test_url))
        wc.mark_preintercept_bypass(test_url)
        self.assertTrue(wc.is_preintercept_bypassed(test_url))
        # Tightened URL matcher rejects bare root & /info /thumbnail /preview endpoints
        orig = "https://cdn.example.org/file/123"
        self.assertFalse(wc.is_preintercept_download_url("https://cdn.example.org/", orig))
        self.assertFalse(wc.is_preintercept_download_url("https://cdn.example.org/api/info?dl=1", orig))
        self.assertFalse(wc.is_preintercept_download_url("https://cdn.example.org/files/123/thumbnail", orig))
        self.assertTrue(wc.is_preintercept_download_url("https://cdn.example.org/dl/archive_part01.rar", orig))

    def test_v150_bridge_clipboard_guard_retry_actions_and_scoped_package_ops(self) -> None:
        """Clipboard auto_open_capture is suppressed, grabber_retry_item/failed re-analyze, sort_fastest penalizes failed debrid, and package ops honor ids."""
        with managed_download_manager() as (_tmp, db, cfg, mgr):
            cfg.auto_open_capture = True
            win = MagicMock()
            bridge = Bridge(win, db, mgr, cfg)
            try:
                # 1. Clipboard source must NOT auto-open capture window even when auto_open_capture=True
                err_item = GrabbedItem(
                    url="https://gated.example/file/1",
                    filename="file.bin",
                    status="error",
                    error="Cloudflare check",
                    can_open_browser=True,
                )
                with patch("aether_dl.bridge.analyze_url", return_value=[err_item]):
                    bridge.grab_links_from_text("https://gated.example/file/1", source="clipboard")
                    deadline = time.monotonic() + 2.0
                    while time.monotonic() < deadline and bridge._analyzing_count > 0:
                        time.sleep(0.02)
                win.open_capture_window.assert_not_called()

                # 2. grabber_sort_fastest does NOT rank failed Debrid items ahead of fast/ready mirrors
                g_err_deb = GrabbedItem(id="e1", url="https://a/1", filename="bad.zip", status="error", speed_tier="debrid")
                g_fast = GrabbedItem(id="f1", url="https://b/2", filename="good.zip", status="ready", speed_tier="fast")
                with bridge._grab_lock:
                    bridge._grabbed = [g_err_deb, g_fast]
                bridge._execute_action("grabber_sort_fastest", {})
                with bridge._grab_lock:
                    self.assertEqual(bridge._grabbed[0].id, "f1")

                # 3. grabber_retry_item removes error card and re-analyzes
                ok_retry = GrabbedItem(url="https://a/1", filename="recovered.zip", status="ready")
                with patch("aether_dl.bridge.analyze_url", return_value=[ok_retry]):
                    res = bridge._execute_action("grabber_retry_item", {"id": "e1"})
                    self.assertTrue(res["ok"])
                    deadline = time.monotonic() + 2.0
                    while time.monotonic() < deadline and bridge._analyzing_count > 0:
                        time.sleep(0.02)
                with bridge._grab_lock:
                    names = [g.filename for g in bridge._grabbed]
                self.assertIn("recovered.zip", names)

                # 4. grabber_set_package_dir & grabber_remove_package respect explicit ids (filtered search)
                p1 = GrabbedItem(id="p1", url="https://p/1", filename="one.zip", package_name="PkgA", save_dir="/old")
                p2 = GrabbedItem(id="p2", url="https://p/2", filename="two.zip", package_name="PkgA", save_dir="/old")
                with bridge._grab_lock:
                    bridge._grabbed = [p1, p2]
                bridge._execute_action("grabber_set_package_dir", {"package_name": "PkgA", "save_dir": "/new", "ids": ["p1"]})
                self.assertEqual(p1.save_dir, "/new")
                self.assertEqual(p2.save_dir, "/old")
                bridge._execute_action("grabber_remove_package", {"package_name": "PkgA", "ids": ["p1"]})
                with bridge._grab_lock:
                    self.assertEqual([g.id for g in bridge._grabbed], ["p2"])
            finally:
                bridge.shutdown()

    def test_v150_resolvers_patterns_b64_dedup_debrid_and_cookie_clone(self) -> None:
        """Multi-range patterns, Base64 URL-span skip, Bunkr/Buzzheavier detection, Debrid safe ints, and cookie jar isolation."""
        from aether_dl import debrid, host_resolvers as hr

        # 1. Multi-range expand_url_pattern
        expanded = la_mod.expand_url_pattern("https://ex.com/s[01-02]e[1-2].mkv")
        self.assertEqual(
            expanded,
            [
                "https://ex.com/s01e1.mkv",
                "https://ex.com/s01e2.mkv",
                "https://ex.com/s02e1.mkv",
                "https://ex.com/s02e2.mkv",
            ],
        )

        # 2. Base64 inside existing URL query param is NOT extracted as a bogus duplicate URL
        import base64
        inner_b64 = base64.b64encode(b"https://inner.example/hidden.zip").decode()
        urls = la_mod.extract_urls(f"https://outer.example/dl?token={inner_b64}")
        self.assertEqual(urls, [f"https://outer.example/dl?token={inner_b64}"])
        # Standalone Base64 string IS decoded (including magnet: and ftps://)
        mag_b64 = base64.b64encode(b"magnet:?xt=urn:btih:" + b"a" * 40).decode()
        self.assertEqual(la_mod.extract_urls(mag_b64), ["magnet:?xt=urn:btih:" + "a" * 40])

        # 3. Bunkr/CyberDrop recognized as file hosts; generic non-Nextcloud /s/ paths excluded
        self.assertTrue(hr.is_file_host("https://bunkr.cr/a/TestAlbum123"))
        self.assertTrue(hr.is_file_host("https://cyberdrop.me/a/Demo123"))
        self.assertFalse(hr.is_file_host("https://news.example.org/s/breaking-story"))

        # 4. Debrid safe int/float helpers never crash on null/non-numeric strings
        self.assertEqual(debrid._safe_int("bad", 7), 7)
        self.assertEqual(debrid._safe_int(None, 0), 0)
        self.assertEqual(debrid._safe_float("nan_str", 1.5), 1.5)

        # 5. load_cookie_jar clones cached jar so caller mutations never corrupt cache
        with tempfile.TemporaryDirectory() as ctmp:
            with patch("aether_dl.cookies._cache_dir", return_value=Path(ctmp)):
                ck_file = Path(ctmp) / "cookies.txt"
                ck_file.write_text("# Netscape HTTP Cookie File\n.example.com\tTRUE\t/\tFALSE\t2147483647\tsid\tabc123\n", encoding="utf-8")
                jar1 = ck_mod.load_cookie_jar("file", str(ck_file))
                assert jar1 is not None
                jar1.clear()
                jar2 = ck_mod.load_cookie_jar("file", str(ck_file))
                assert jar2 is not None
                self.assertEqual(len(list(jar2)), 1)

    def test_v150_adversarial_b64_ftps_fb_unwrap_gdrive_confirm_gofile_sub_debrid_cache(self) -> None:
        """Base64 ftps:// decoding, l.facebook.com unwrap before media fast-path, GDrive confirm form with 'Sign in' navbar, GoFile subfolder fragment, Debrid cache isolation, and Nextcloud guard."""
        import base64
        from aether_dl import debrid, host_resolvers as hr

        # 1. Base64 ftps:// standalone decoding
        ftps_url = "ftps://files.example.com/archive.zip"
        ftps_b64 = base64.b64encode(ftps_url.encode()).decode()
        self.assertEqual(la_mod.extract_urls(f"mirror: {ftps_b64}"), [ftps_url])

        # 2. l.facebook.com query redirector unwraps before media-host fast-path
        fb_redir = "https://l.facebook.com/l.php?u=https%3A%2F%2Fcdn.example.com%2Frelease.zip"
        with (
            patch.object(la_mod, "_analyze_with_ytdlp") as ytdlp_mock,
            patch.object(la_mod, "resolve_file_host", return_value=None),
            patch.object(
                la_mod,
                "probe_http",
                return_value={
                    "resolved_url": "https://cdn.example.com/release.zip",
                    "filename": "release.zip",
                    "content_length": 4096,
                    "supports_range": True,
                    "is_html": False,
                    "is_attachment": True,
                    "content_type": "application/zip",
                    "status_code": 200,
                    "has_content_disposition": True,
                },
            ),
        ):
            items = la_mod.analyze_url(fb_redir)
            ytdlp_mock.assert_not_called()
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0].resolved_url, "https://cdn.example.com/release.zip")

        # 3. Google Drive confirm form succeeds even if page navbar says "Sign in"
        confirm_html = (
            '<html><body><a href="https://accounts.google.com">Sign in</a>'
            '<form id="download-form" action="https://drive.usercontent.google.com/download">'
            '<input name="id" value="abc123"/><input name="confirm" value="t"/><input name="uuid" value="u1"/>'
            "</form></body></html>"
        )
        stream_calls = [0]

        class _FakeStreamResp:
            def __init__(self, idx: int) -> None:
                self.status_code = 200
                if idx == 0:
                    self.url = "https://drive.usercontent.google.com/download?id=abc123&export=download&confirm=t"
                    self.headers = {"content-type": "text/html; charset=utf-8"}
                    self._chunks = [confirm_html.encode()]
                else:
                    self.url = "https://drive.usercontent.google.com/download?id=abc123&confirm=t&uuid=u1"
                    self.headers = {
                        "content-type": "application/octet-stream",
                        "content-disposition": 'attachment; filename="big.iso"',
                        "content-length": "999999",
                        "accept-ranges": "bytes",
                    }
                    self._chunks = []
                self.encoding = "utf-8"

            def __enter__(self) -> "_FakeStreamResp":
                return self

            def __exit__(self, *_a: object) -> None:
                return None

            def iter_bytes(self, chunk_size: int = 65536):
                yield from self._chunks

        class _FakeClient:
            def __init__(self, *args: object, **kwargs: object) -> None:
                self.cookies = MagicMock(jar=[])

            def __enter__(self) -> "_FakeClient":
                return self

            def __exit__(self, *_a: object) -> None:
                return None

            def stream(self, method: str, url: str, **kwargs: object) -> _FakeStreamResp:
                idx = stream_calls[0]
                stream_calls[0] += 1
                return _FakeStreamResp(idx)

        with patch.object(hr.httpx, "Client", _FakeClient):
            gd_items = hr._resolve_gdrive("https://drive.google.com/file/d/abc123/view")
        self.assertEqual(len(gd_items), 1)
        self.assertEqual(gd_items[0].status, "ready")
        self.assertEqual(gd_items[0].filename, "big.iso")

        # 4. GoFile subfolder single-file entry preserves #child_id fragment when force_fragment=True
        sub_items = hr.parse_gofile_response(
            {
                "status": "ok",
                "data": {
                    "name": "Sub",
                    "children": {
                        "only1": {"id": "only1", "type": "file", "name": "inner.bin", "link": "https://cdn.gofile.io/inner.bin", "size": 50},
                    },
                },
            },
            "tok123",
            "https://gofile.io/d/root1",
            force_fragment=True,
        )
        self.assertEqual(len(sub_items), 1)
        self.assertEqual(sub_items[0].url, "https://gofile.io/d/root1#only1")

        # 5. Debrid empty-key torbox/premiumize never poisons domain cache
        debrid.invalidate_domain_cache()
        self.assertEqual(debrid.get_provider_domains("torbox", ""), frozenset())
        self.assertEqual(len(debrid._DOMAINS_CACHE), 0)

        # 6. resolve_file_host ignores generic non-Nextcloud /s/ paths
        self.assertIsNone(hr.resolve_file_host("https://news.example.org/s/breaking-story"))

    def test_v150_pass2_cookie_clone_multiseg_samesite_deepscan_mega_and_bridge_init(self) -> None:
        """Pass-2 regressions: _clone_cookies really isolates CookieJar/httpx.Cookies, _same_site_for_cookies
        handles multi-label TLDs, Deep Scan preserves /api/file/ & 1fichier/? & stages MEGA cleanly."""
        import http.cookiejar
        import http.server
        import httpx
        from tests.helpers import local_http_server
        from aether_dl import host_resolvers as hr, link_analyzer as la
        from aether_dl.bridge import Bridge
        from aether_dl.models import GrabbedItem

        # 1. _clone_cookies isolates http.cookiejar.CookieJar & httpx.Cookies without RLock TypeError
        cj = http.cookiejar.CookieJar()
        ck_hc = httpx.Cookies()
        ck_hc.set("sid", "orig", domain="example.com", path="/")
        for c in ck_hc.jar:
            cj.set_cookie(c)
        cj_clone = hr._clone_cookies(cj)
        self.assertIsNot(cj_clone, cj)
        self.assertEqual(len(list(cj_clone)), 1)
        cj_clone.clear()
        self.assertEqual(len(list(cj)), 1)

        hc_clone = hr._clone_cookies(ck_hc)
        self.assertIsNot(hc_clone, ck_hc)
        self.assertEqual(hc_clone.get("sid", domain="example.com"), "orig")
        hc_clone.set("sid", "mutated", domain="example.com", path="/")
        self.assertEqual(ck_hc.get("sid", domain="example.com"), "orig")

        # 2. _same_site_for_cookies respects multi-label TLDs (.co.uk)
        self.assertFalse(hr._same_site_for_cookies("https://evil.co.uk/a", "https://company.co.uk/b"))
        self.assertTrue(hr._same_site_for_cookies("https://cdn.company.co.uk/a", "https://company.co.uk/b"))

        # 3. Deep Scan preserves Pixeldrain /api/file/, 1Fichier root query, and stages MEGA with resolved_url='' & host_key='mega'
        html = (
            "<html><head><title>Mirrors</title></head><body>"
            '<a href="https://pixeldrain.com/api/file/AbCd1234">Pixeldrain Direct</a>'
            '<a href="https://1fichier.com/?abcdef123456">1Fichier</a>'
            '<a href="https://mega.nz/file/AbCdEfGh#1234567890abcdef">MEGA</a>'
            "</body></html>"
        ).encode("utf-8")

        class _HtmlHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html)))
                self.end_headers()
                self.wfile.write(html)

        with local_http_server(_HtmlHandler) as (_srv, _port, base_url):
            items = la._scrape_download_links(f"{base_url}/page")
        by_url = {it.url: it for it in items}
        self.assertIn("https://pixeldrain.com/api/file/AbCd1234", by_url)
        self.assertIn("https://1fichier.com/?abcdef123456", by_url)
        mega_it = by_url.get("https://mega.nz/file/AbCdEfGh#1234567890abcdef")
        self.assertIsNotNone(mega_it)
        assert mega_it is not None
        self.assertEqual(mega_it.engine, "mega")
        self.assertEqual(mega_it.resolved_url, "")
        self.assertEqual(mega_it.host_key, "mega")

        # 4. Bridge._grabbed_to_download_item preserves empty resolved_url for MEGA so _download_mega resolves AES-CTR URL
        fake_bridge = Bridge.__new__(Bridge)
        fake_bridge.settings = MagicMock(download_dir="/tmp", auto_extract=False)
        dl_mega = fake_bridge._grabbed_to_download_item(
            GrabbedItem(url=mega_it.url, resolved_url="", filename="MEGA File", engine="mega", host_key="mega")
        )
        self.assertEqual(dl_mega.resolved_url, "")

    def test_v150_pass3_ip_us_to_domain_scope_https_downgrade_cookie_scrub_and_legacy_mega(self) -> None:
        """Pass-3 regressions: IPv4 literals are never conflated, us.to is treated as multi-label TLD,
        HTTPS->HTTP downgrades scrub Secure cookies, and legacy mega.nz/#! stages as 'MEGA File'."""
        import http.server
        import httpx
        from tests.helpers import local_http_server
        from aether_dl import host_resolvers as hr, link_analyzer as la, web_capture as wc

        # 1. IPv4 literals must NOT share a registrable domain
        self.assertEqual(wc._registrable_domain("198.51.100.1"), "198.51.100.1")
        self.assertNotEqual(wc._registrable_domain("198.51.100.1"), wc._registrable_domain("203.0.100.1"))
        self.assertEqual(wc._registrable_domain("a.com.sg"), "a.com.sg")
        self.assertNotEqual(wc._registrable_domain("a.com.sg"), wc._registrable_domain("b.com.sg"))

        # 2. us.to multi-label TLD prevents evil.us.to leak AND enables vikingf1le.us.to <-> vikingfile.com alias
        self.assertFalse(hr._same_site_for_cookies("https://vikingf1le.us.to/f/1", "https://evil.us.to/dl"))
        self.assertTrue(hr._same_site_for_cookies("https://vikingf1le.us.to/f/1", "https://vikingfile.com/dl"))
        self.assertTrue(wc._same_host_family(wc._registrable_domain("vikingf1le.us.to"), wc._registrable_domain("vikingfile.com")))

        # 3. _finalize_probed_headers strips Secure cookies on same-site HTTPS -> HTTP downgrade
        client = httpx.Client()
        try:
            import http.cookiejar

            sec_ck = http.cookiejar.Cookie(
                version=0, name="SID", value="topsecret", port=None, port_specified=False,
                domain=".1fichier.com", domain_specified=True, domain_initial_dot=True,
                path="/", path_specified=True, secure=True, expires=None, discard=True,
                comment=None, comment_url=None, rest={}, rfc2109=False,
            )
            client.cookies.jar.set_cookie(sec_ck)
            res_hdrs = hr._finalize_probed_headers(
                client,
                {"Referer": "https://1fichier.com/", "Cookie": "SID=topsecret"},
                "https://dl.1fichier.com/c1",
                "http://a-12.1fichier.com/c1",
            )
            self.assertNotIn("Cookie", res_hdrs or {})
        finally:
            client.close()

        # 4. Deep Scan on legacy mega.nz/#! link stages 'MEGA File' (not 'mega.nz')
        html = b'<html><body><a href="https://mega.nz/#!AbCdEfGh!1234567890abcdef">Legacy MEGA</a></body></html>'

        class _MegaHtmlHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(html)))
                self.end_headers()
                self.wfile.write(html)

        with local_http_server(_MegaHtmlHandler) as (_srv, _port, base_url):
            items = la._scrape_download_links(f"{base_url}/page")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].filename, "MEGA File")
        self.assertEqual(items[0].resolved_url, "")
        self.assertEqual(items[0].host_key, "mega")

    def test_v150_pass4_wire_secure_cookie_downgrade_deepscan_placeholder_and_preintercept_snapshot(self) -> None:
        """Pass-4 regressions: merge_cookie_header_into_jar marks HTTPS cookies secure=True so HTTP redirects
        never leak them on the wire; Deep Scan creates dotless file-host placeholders; Chromium pre-intercept
        uses its event-time session_snapshot instead of racing with a newer capture session."""
        import http.server
        from tests.helpers import local_http_server
        from aether_dl import link_analyzer as la, net_utils as nu, web_capture as wc

        # 1. merge_cookie_header_into_jar sets secure=True for https:// URLs
        hdrs_out, merged = nu.merge_cookie_header_into_jar(
            {"Cookie": "SID=topsecret"},
            None,
            "https://dl.1fichier.com/c1",
        )
        self.assertNotIn("Cookie", hdrs_out)
        assert merged is not None
        ck_list = list(merged.jar)
        self.assertEqual(len(ck_list), 1)
        self.assertTrue(ck_list[0].secure)

        # 2. Deep Scan creates dotless placeholder for query-only 1fichier.com/?... links
        html = (
            b'<html><body>'
            b'<a href="https://1fichier.com/?tok1">Part 1</a>'
            b'<a href="https://1fichier.com/?tok2">Part 2</a>'
            b'</body></html>'
        )

        class _H(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(html)))
                self.end_headers()
                self.wfile.write(html)

        with local_http_server(_H) as (_srv, _port, base_url):
            items = la._scrape_download_links(f"{base_url}/page")
        self.assertEqual(len(items), 2)
        for it in items:
            self.assertNotIn(".", it.filename)

        # 3. ChromiumCaptureManager._handle_preintercept_download uses event-time session_snapshot
        bridge = MagicMock()
        bridge.settings.download_dir = "/tmp/default"
        bridge.settings.auto_extract = False
        cap = wc.ChromiumCaptureManager(bridge)
        snap1 = ({"orig_url": "https://host1.example/f1", "save_dir": "/tmp/dir1", "grabbed_id": "G1", "replace_download_id": ""}, "https://host1.example/f1", "UA1", 1)
        # Simulate Session 2 opening while _export_cookies() is in flight
        def _advancing_export() -> list[dict[str, object]]:
            cap._context = {"orig_url": "https://host2.example/f2", "save_dir": "/tmp/dir2", "grabbed_id": "G2", "replace_download_id": ""}
            cap._session_seq = 2
            return []

        close_seqs: list[int | None] = []
        with (
            patch.object(cap, "_export_cookies", side_effect=_advancing_export),
            patch.object(cap, "close_window", side_effect=lambda **_kw: close_seqs.append(_kw.get("expected_session_seq"))),
        ):
            cap._handle_preintercept_download("https://cdn1.example/file.zip", {}, session_snapshot=snap1)
            time.sleep(0.1)
        bridge.on_capture_completed.assert_called_once_with("G1", "")
        enq_item = bridge.downloader.enqueue_items.call_args[0][0][0]
        self.assertEqual(Path(enq_item.save_dir), Path("/tmp/dir1"))
        self.assertEqual(close_seqs, [1])

    def test_v150_pass5_mega_folder_redownload_bridge_emit_fresh_snap_and_chromium_unwrap_isolation(self) -> None:
        """Pass-5 regressions: MEGA folder redownload preserves mega-node://, _emit_downloads_update takes
        fresh snapshot under _dl_emit_lock, and CaptureSessionManager Chromium unwrap does not clobber Session 2."""
        from aether_dl import web_capture as wc
        from aether_dl.bridge import Bridge
        from aether_dl.models import DownloadItem

        # 1. Bridge.download_redownload preserves mega-node:// for MEGA folder files
        with managed_download_manager() as (tmp, db, cfg, mgr):
            win = MagicMock()
            bridge = Bridge(win, db, mgr, cfg)
            try:
                it_folder = DownloadItem(
                    url="https://mega.nz/file/CHILD123#KEY",
                    resolved_url="mega-node://FOLDER999/CHILD123",
                    filename="inside.zip",
                    save_dir=str(tmp),
                    engine="mega",
                    status="completed",
                )
                with mgr._lock:
                    mgr._items[it_folder.id] = it_folder
                    db.upsert_download(it_folder)
                with patch.object(mgr, "enqueue_items") as enq_mock:
                    bridge._execute_action("download_redownload", {"id": it_folder.id})
                new_dl = enq_mock.call_args[0][0][0]
                self.assertEqual(new_dl.resolved_url, "mega-node://FOLDER999/CHILD123")

                # 2. _emit_downloads_update ignores stale pre-lock snap and emits live snapshot
                emitted: list[dict[str, object]] = []
                with patch.object(bridge, "emit_event", side_effect=lambda _n, p: emitted.append(p)):
                    bridge._emit_downloads_update({"downloads": []})
                self.assertEqual(len(emitted), 1)
                self.assertEqual(len(emitted[0]["downloads"]), 1)  # type: ignore[arg-type]
            finally:
                bridge.shutdown()

        # 3. CaptureSessionManager Chromium unwrap uses event-time grabbed_id & session_seq (never clobbers Session 2)
        mock_bridge = MagicMock()
        csm = wc.CaptureSessionManager(None, mock_bridge)
        csm._context = {"grabbed_id": "CARD_B", "save_dir": "/tmp/b"}
        csm._chromium._context = {"grabbed_id": "CARD_B", "save_dir": "/tmp/b"}
        csm._chromium._session_seq = 2
        close_seqs: list[int | None] = []
        with (
            patch.object(csm._chromium, "_export_cookies", return_value=[]),
            patch.object(csm._chromium, "close_window", side_effect=lambda **_kw: close_seqs.append(_kw.get("expected_session_seq"))),
        ):
            csm._chromium._handle_unwrap("CARD_A", "https://final-a.example/file.zip", expected_session_seq=1)
        self.assertEqual(close_seqs, [1])
        mock_bridge.on_capture_unwrapped.assert_called_once_with("CARD_A", "https://final-a.example/file.zip")

    def test_v150_pass6_capture_minimize_promoted_disconnect_and_webkit_close_isolation(self) -> None:
        """Pass-6 regressions: _minimize_window respects expected_session_seq, _on_ws_disconnect skips promoted
        streams, _promote_completed_stream passes session_seq, and WebKit _close_webkit_window never kills Chromium."""
        from aether_dl import web_capture as wc

        mock_bridge = MagicMock()
        csm = wc.CaptureSessionManager(None, mock_bridge)
        cap = csm._chromium

        # 1. _minimize_window ignores stale expected_session_seq
        cap._ws = MagicMock(_closed=False)
        cap._primary_target_id = "tid2"
        cap._session_seq = 2
        cap._minimize_window(expected_session_seq=1)
        cap._ws.call.assert_not_called()

        # 2. _on_ws_disconnect does not fail already-promoted downloads
        fake_item = MagicMock(id="dl_prom")
        cap._live_downloads["g_prom"] = {
            "handoff_mode": "browser",
            "promoted": True,
            "cancelled": False,
            "dl_item": fake_item,
            "session_seq": 1,
        }
        with patch.object(cap, "_terminate_proc"):
            cap._on_ws_disconnect(disconnected_ws=cap._ws)
        mock_bridge.downloader.fail_webkit_download.assert_not_called()

        # 3. _promote_completed_stream with session_seq=1 passes expected_session_seq=1 even if _live_downloads was cleared
        close_seqs: list[int | None] = []
        with patch.object(cap, "close_window", side_effect=lambda **_kw: close_seqs.append(_kw.get("expected_session_seq"))):
            cap._promote_completed_stream("g_prom", "dl_prom", Path("/tmp/p"), Path("/tmp/t"), session_seq=1)
        self.assertEqual(close_seqs, [1])

        # 4. _close_webkit_window never touches self._chromium
        with (
            patch.object(csm._chromium, "is_running", return_value=True),
            patch.object(csm._chromium, "close_window") as chr_close,
        ):
            csm._close_webkit_window()
        chr_close.assert_not_called()


if __name__ == "__main__":
    unittest.main()
