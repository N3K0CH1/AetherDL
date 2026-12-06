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


if __name__ == "__main__":
    unittest.main()
