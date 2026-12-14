# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Regression tests for v1.8.9 Fileq native multi-chunk fixes and full-codebase audit fixes."""

from __future__ import annotations

import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import httpx

from aether_dl.archives import detect_archive_encryption, detect_archive_file_encryption
from aether_dl.bridge import Bridge
from aether_dl.capture.chromium_manager import ChromiumCaptureManager
from aether_dl.capture.js_loader import FLOW_ASSISTANT_PROBE_JS
from aether_dl.capture.policy import (
    _PREINTERCEPT_BYPASS,
    is_preintercept_bypassed,
    mark_preintercept_bypass,
)
from aether_dl.cookies import save_capture_cookies
from aether_dl.database import Database
from aether_dl.engine.manager import DownloadManager
from aether_dl.mega_engine import mega_b64encode, stream_mega_file
from aether_dl.models import AppSettings, DownloadItem
from aether_dl.net_utils import (
    CurlCffiHttpClient,
    _map_cffi_exception,
    has_curl_cffi,
)
from aether_dl.proxy_manager import ProxyManager, parse_proxy_line
from aether_dl.resolvers.common import _export_client_cookies, parse_host_cooldown_seconds
from aether_dl.torrents.bencode import _bencode_raw
from aether_dl.updater import _select_compatible_simple_version


class TestV189CurlCffiAndFileqCapture(unittest.TestCase):
    def test_curl_cffi_streaming_uses_low_speed_timeouts_and_strips_conflicting_headers(self) -> None:
        captured_kwargs: dict[str, Any] = {}

        class _FakeResp:
            status_code = 200
            url = "https://fs3.fileq.net/d/tok/file.rar"
            headers = {"Content-Length": "1048576", "Content-Type": "application/octet-stream"}

            def iter_content(self):
                yield b"DATA"

            def close(self) -> None:
                pass

        class _FakeSession:
            def __init__(self) -> None:
                self.cookies = {}
                self.closed = False

            def request(self, method: str, url: str, **kwargs: Any) -> _FakeResp:
                captured_kwargs["method"] = method
                captured_kwargs["url"] = url
                captured_kwargs.update(kwargs)
                return _FakeResp()

            def close(self) -> None:
                self.closed = True

        cli = CurlCffiHttpClient(
            headers={
                "User-Agent": "Mozilla/5.0 HeadlessChrome/131.0.0.0 Safari/537.36",
                "Sec-CH-UA": '"HeadlessChrome";v="131"',
                "Sec-CH-UA-Platform": '"Linux"',
                "Sec-Fetch-User": "?1",
                "Upgrade-Insecure-Requests": "1",
                "Accept-Language": "en-US,en;q=0.9",
            },
            timeout=httpx.Timeout(12.0, connect=8.0, read=15.0),
        )
        fake_sess = _FakeSession()
        with patch.object(cli, "_ensure_session", return_value=fake_sess):
            with cli.stream("GET", "https://fs3.fileq.net/d/tok/file.rar", headers={"Range": "bytes=0-1023"}) as resp:
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(b"".join(resp.iter_bytes()), b"DATA")

        # Streaming MUST pass curl_cffi's native (connect, read) tuple timeout (never curl_options on request(), which raises TypeError on curl_cffi 0.17+)
        self.assertEqual(captured_kwargs.get("timeout"), (8.0, 15.0))
        self.assertIsNone(captured_kwargs.get("accept_encoding"))
        self.assertEqual(captured_kwargs.get("stream_buffer_chunks"), 32)
        self.assertNotIn("curl_options", captured_kwargs)

        sent_hdrs = {k.lower(): v for k, v in (captured_kwargs.get("headers") or {}).items()}
        self.assertEqual(sent_hdrs.get("sec-ch-ua"), '"Google Chrome";v="131"')
        self.assertEqual(sent_hdrs.get("sec-ch-ua-platform"), '"Linux"')
        # Nav-only headers are explicitly suppressed (None) on Range requests so curl_cffi default_headers cannot re-inject them
        self.assertIsNone(sent_hdrs.get("sec-fetch-user"))
        self.assertIsNone(sent_hdrs.get("upgrade-insecure-requests"))
        self.assertIsNone(sent_hdrs.get("sec-fetch-mode"))
        self.assertIsNone(sent_hdrs.get("sec-fetch-dest"))
        self.assertIn("Chrome/131.0.0.0", sent_hdrs.get("user-agent", ""))
        self.assertNotIn("HeadlessChrome", sent_hdrs.get("user-agent", ""))
        self.assertEqual(sent_hdrs.get("accept-language"), "en-US,en;q=0.9")
        cli.close()
        self.assertTrue(cli._closed)

    def test_map_cffi_exception_classifies_proxy_errors(self) -> None:
        class ProxyError(Exception):
            pass

        mapped = _map_cffi_exception(ProxyError("CONNECT tunnel failed"))
        self.assertIsInstance(mapped, httpx.ProxyError)
        mapped2 = _map_cffi_exception(RuntimeError("curl: (56) Proxy CONNECT aborted"))
        self.assertIsInstance(mapped2, httpx.ProxyError)

    def test_exact_preintercept_bypass_does_not_poison_domain_cdn_urls(self) -> None:
        _PREINTERCEPT_BYPASS.clear()
        try:
            page_url = "https://fileq.net/13x2ajgtsjhe"
            other_page = "https://fileq.net/99otherfile"
            cdn_url = "https://fs3.fileq.net/d/tok123/game.rar"
            mark_preintercept_bypass(page_url, exact=True)
            self.assertTrue(is_preintercept_bypassed(page_url))
            self.assertFalse(is_preintercept_bypassed(other_page))
            self.assertFalse(is_preintercept_bypassed(cdn_url))
        finally:
            _PREINTERCEPT_BYPASS.clear()

    def test_cdp_response_stage_records_post_redirect_and_allows_subframe_attachment(self) -> None:
        bridge = MagicMock()
        bridge.settings = AppSettings(download_dir=tempfile.gettempdir(), notifications=False)
        mgr = ChromiumCaptureManager(bridge)
        mgr._ws = MagicMock(_closed=False)
        mgr._session_seq = 5
        mgr._context = {
            "orig_url": "https://fileq.net/13x2ajgtsjhe",
            "save_dir": tempfile.gettempdir(),
            "grabbed_id": "g1",
            "replace_download_id": "",
        }
        mgr._current_url = "https://fileq.net/13x2ajgtsjhe"

        # 1. Response-stage 302 from POST must populate _recent_requests[req_id] so redirected GET sees method=POST
        mgr._on_cdp_event(
            "Fetch.requestPaused",
            {
                "requestId": "r-post-302",
                "networkId": "net-1",
                "request": {
                    "url": "https://fileq.net/13x2ajgtsjhe",
                    "method": "POST",
                    "headers": {"User-Agent": "Mozilla/5.0 Chrome/131.0"},
                },
                "resourceType": "Document",
                "responseStatusCode": 302,
                "responseHeaders": [{"name": "Location", "value": "https://fs3.fileq.net/d/tok/game.rar"}],
            },
        )
        self.assertEqual(mgr._recent_requests.get("r-post-302"), ("POST", "https://fileq.net/13x2ajgtsjhe"))

        # 2. Subframe Response-stage binary attachment must trigger _handle_preintercept_download
        with patch.object(mgr, "_handle_preintercept_download") as pre_mock:
            mgr._on_cdp_event(
                "Fetch.requestPaused",
                {
                    "requestId": "r-sub-bin",
                    "networkId": "net-2",
                    "frameId": "subframe-99",
                    "request": {
                        "url": "https://fs3.fileq.net/d/tok/game.rar",
                        "method": "GET",
                        "headers": {"User-Agent": "Mozilla/5.0 Chrome/131.0"},
                    },
                    "resourceType": "Document",
                    "responseStatusCode": 200,
                    "responseHeaders": [
                        {"name": "Content-Type", "value": "application/octet-stream"},
                        {"name": "Content-Disposition", "value": 'attachment; filename="game.rar"'},
                        {"name": "Content-Length", "value": "52428800"},
                    ],
                },
            )
            # Wait briefly for the spawned preintercept thread
            deadline = time.monotonic() + 2.0
            while not pre_mock.called and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(pre_mock.called, "Subframe Response-stage attachment must be pre-intercepted")
            self.assertTrue(pre_mock.call_args.kwargs.get("is_response_stage"))


class TestV189FlowAssistantHardening(unittest.TestCase):
    def _run_js(self, script: str) -> dict[str, Any]:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node not installed")
        proc = subprocess.run(
            [node_bin],
            input=f"process.stdout.write(String({script}));",
            capture_output=True,
            text=True,
            timeout=15,
        )
        if proc.returncode != 0:
            self.fail(f"node failed ({proc.returncode}): {proc.stderr}")
        return json.loads(proc.stdout)

    def test_post_form_skips_noop_double_submit_and_cleared_countdown_does_not_loop(self) -> None:
        probe_src = json.dumps(FLOW_ASSISTANT_PROBE_JS)
        harness = f"""(() => {{
          let fakeNow = 10000;
          Date.now = () => fakeNow;
          const makeEl = (tag, text, attrsInit, rect) => {{
            const attrs = new Map(Object.entries(attrsInit || {{}}));
            const el = {{
              tagName: tag.toUpperCase(),
              type: attrs.get('type') || '',
              id: attrs.get('id') || '',
              className: attrs.get('class') || '',
              href: attrs.get('href') || '',
              name: attrs.get('name') || '',
              value: attrs.get('value') || '',
              textContent: text || '',
              innerText: text || '',
              disabled: false,
              style: {{}},
              children: [],
              getAttribute: (k) => (attrs.has(k) ? attrs.get(k) : null),
              setAttribute: (k, v) => attrs.set(k, String(v)),
              removeAttribute: (k) => attrs.delete(k),
              getBoundingClientRect: () => rect || {{ left: 100, top: 100, width: 160, height: 42, right: 260, bottom: 142 }},
              scrollIntoView: () => {{}},
              closest: () => null,
              matches: () => false,
              querySelector: () => null,
              querySelectorAll: () => [],
              contains: (o) => o === el,
            }};
            return el;
          }};

          const postForm = makeEl('form', '', {{ method: 'POST', action: '/dl' }});
          const btn = makeEl('button', 'Create Download Link', {{ id: 'downloadbtn', type: 'submit' }});
          btn.closest = (sel) => (sel === 'form' ? postForm : null);
          const timerEl = makeEl('span', '5', {{ id: 'seconds', 'data-seconds': '7' }});

          const loc = {{ href: 'https://fileq.net/13x2ajgtsjhe', hostname: 'fileq.net', pathname: '/13x2ajgtsjhe', origin: 'https://fileq.net' }};
          globalThis.window = globalThis;
          window.location = loc;
          window.innerWidth = 1280;
          window.innerHeight = 800;
          window.scrollY = 0;
          window.__aetherCdpTrustedClick = true;
          window.getComputedStyle = () => ({{ display: 'block', visibility: 'visible', opacity: '1', pointerEvents: 'auto', position: 'static', zIndex: '0', backgroundColor: 'rgb(20,20,20)' }});
          window.addEventListener = () => {{}};
          globalThis.document = {{
            URL: loc.href,
            readyState: 'complete',
            title: 'Fileq',
            body: {{ innerText: 'Wait 5 seconds', textContent: 'Wait 5 seconds' }},
            documentElement: {{ clientWidth: 1280, clientHeight: 800, innerText: 'Wait 5 seconds', textContent: 'Wait 5 seconds' }},
            querySelector: (sel) => {{
              if (sel.includes('captcha') || sel.includes('turnstile') || sel.includes('challenge') || sel.includes('altcha') || sel.includes('iframe')) return null;
              if (sel === '#seconds' || sel.includes('#seconds') || sel.includes('data-seconds')) return timerEl;
              if (sel.includes('downloadbtn')) return btn;
              return null;
            }},
            querySelectorAll: (sel) => {{
              if (sel.includes('captcha') || sel.includes('turnstile') || sel.includes('challenge') || sel.includes('altcha') || sel.includes('iframe')) return [];
              if (sel.includes('#seconds') || sel.includes('data-seconds')) return [timerEl];
              if (sel.includes('button') || sel.includes('downloadbtn')) return [btn];
              return [];
            }},
            elementFromPoint: () => btn,
            addEventListener: () => {{}},
          }};
          btn.ownerDocument = document;
          timerEl.ownerDocument = document;
          postForm.ownerDocument = document;

          const runProbe = () => JSON.parse(eval({probe_src}));

          // 1. Live countdown shows 5s -> state=countdown
          const r1 = runProbe();
          // 2. Timer clears textContent to "" while static data-seconds="7" remains -> MUST NOT loop on 7s!
          timerEl.textContent = '';
          timerEl.innerText = '';
          globalThis.document.body.innerText = 'Create Download Link';
          globalThis.document.documentElement.innerText = 'Create Download Link';
          const r2 = runProbe();
          // 3. Even 6000ms later, POST form button MUST NOT silently double-submit without popup block
          fakeNow += 6000;
          const r3 = runProbe();

          return JSON.stringify({{ r1: r1.state, r1Sec: r1.seconds, r2: r2.state, r3: r3.state }});
        }})()"""
        res = self._run_js(harness)
        self.assertEqual(res["r1"], "countdown")
        self.assertEqual(res["r1Sec"], 5)
        self.assertEqual(res["r2"], "cdp_click")
        self.assertEqual(res["r3"], "already_clicked")


class TestV189AuditFixesAcrossSubsystems(unittest.TestCase):
    def test_mega_shifted_206_never_silently_succeeds(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aether_v189_mega_") as tmp:
            dest = Path(tmp) / "out.bin.part"
            dest.write_bytes(b"A" * 64)
            key_b64 = mega_b64encode(b"\x01" * 32)
            mega_url = f"https://mega.nz/file/AbCdEfGh#{key_b64}"

            class _Bad206Resp:
                status_code = 206
                headers = {"Content-Range": "bytes 999-1023/1024"}

                def __enter__(self):
                    return self

                def __exit__(self, *a):
                    pass

                def iter_bytes(self, chunk_size: int = 65536):
                    yield b"x" * 25

            class _FakeClient:
                def __enter__(self):
                    return self

                def __exit__(self, *a):
                    pass

                def stream(self, *_a, **_kw):
                    return _Bad206Resp()

            with patch("aether_dl.mega_engine._make_mega_http_client", return_value=_FakeClient()), patch(
                "aether_dl.mega_engine.fetch_mega_file_download",
                return_value=("https://gfs.mega.example/dl/1", 1024, "out.bin"),
            ), patch("aether_dl.mega_engine.time.sleep"):
                with self.assertRaises(RuntimeError):
                    stream_mega_file(
                        url=mega_url,
                        resolved_url="https://gfs.mega.example/dl/1",
                        part_path=dest,
                        consume_rate=lambda _n, _s: None,
                        should_stop=lambda: False,
                        on_chunk=lambda _w, _t: None,
                        max_chunks=1,
                        expected_size=1024,
                        expected_filename="out.bin",
                    )

    def test_7z_encoded_header_encryption_detection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aether_v189_7z_") as tmp:
            # Minimal 7z header pointing to kEncodedHeader (0x17) containing coder flags 0x24 + 7zAES coder ID (06 f1 07 01)
            next_hdr = bytes([0x17, 0x24, 0x06, 0xF1, 0x07, 0x01, 0x00])
            start_hdr = b"7z\xbc\xaf\x27\x1c\x00\x04" + b"\x00\x00\x00\x00"
            start_hdr += struct.pack("<QQI", 0, len(next_hdr), 0)
            p_enc = Path(tmp) / "enc.7z"
            p_enc.write_bytes(start_hdr + next_hdr)
            self.assertIs(detect_archive_file_encryption(p_enc), True)
            self.assertIs(detect_archive_encryption(start_hdr + next_hdr), True)

            # kEncodedHeader with plain LZMA2 (no AES coder) -> None (indeterminate, not falsely encrypted)
            next_plain = bytes([0x17, 0x21, 0x21, 0x01, 0x00])
            start_plain = b"7z\xbc\xaf\x27\x1c\x00\x04" + b"\x00\x00\x00\x00"
            start_plain += struct.pack("<QQI", 0, len(next_plain), 0)
            p_plain = Path(tmp) / "plain.7z"
            p_plain.write_bytes(start_plain + next_plain)
            self.assertIsNone(detect_archive_file_encryption(p_plain))
            self.assertIsNone(detect_archive_encryption(start_plain + next_plain))

    def test_data_uri_percent_encoded_binary_bytes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aether_v189_data_") as tmp:
            db = Database(Path(tmp) / "d.db")
            dm = DownloadManager(db, AppSettings(download_dir=tmp, notifications=False))
            try:
                it = DownloadItem(
                    url="data:application/octet-stream,%FF%00%FE%01",
                    resolved_url="data:application/octet-stream,%FF%00%FE%01",
                    filename="raw.bin",
                    save_dir=tmp,
                    engine="data",
                )
                dm._items[it.id] = it
                db.upsert_download(it)
                out = dm._download_data_uri(it.id, threading.Event(), threading.Event())
                self.assertEqual(out.read_bytes(), b"\xff\x00\xfe\x01")
            finally:
                dm.shutdown()
                db.close()

    def test_db_recover_interrupted_scrubs_secrets_and_syncs_disk_size(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aether_v189_db_") as tmp:
            f_path = Path(tmp) / "archive.zip"
            f_path.write_bytes(b"Z" * 4096)
            db_path = Path(tmp) / "rec.db"
            db1 = Database(db_path)
            it = DownloadItem(
                url="https://example.com/archive.zip",
                resolved_url="https://example.com/archive.zip",
                filename="archive.zip",
                save_dir=tmp,
                status="extracting",
                total_bytes=0,
                downloaded_bytes=123,
                extra_headers={"Cookie": "sid=secret", "Authorization": "Bearer tok", "Referer": "https://example.com"},
            )
            db1.upsert_download(it)
            db1.close()

            db2 = Database(db_path)
            try:
                loaded = db2.get_all_downloads()
                self.assertEqual(len(loaded), 1)
                rec = loaded[0]
                self.assertEqual(rec.status, "completed")
                self.assertEqual(rec.total_bytes, 4096)
                self.assertEqual(rec.downloaded_bytes, 4096)
                self.assertNotIn("Cookie", rec.extra_headers)
                self.assertNotIn("Authorization", rec.extra_headers)
                self.assertEqual(rec.extra_headers.get("Referer"), "https://example.com")
            finally:
                db2.close()

    def test_proxy_parse_fragment_at_and_password_hash(self) -> None:
        p1 = parse_proxy_line("http://1.2.3.4:8080#team@office")
        self.assertIsNotNone(p1)
        assert p1 is not None
        self.assertEqual((p1["host"], p1["port"], p1["username"], p1["label"]), ("1.2.3.4", 8080, "", "team@office"))

        p2 = parse_proxy_line("socks5://u1:pa#ss@1.2.3.4:1080")
        self.assertIsNotNone(p2)
        assert p2 is not None
        self.assertEqual((p2["host"], p2["port"], p2["username"], p2["password"]), ("1.2.3.4", 1080, "u1", "pa#ss"))

        p3 = parse_proxy_line("socks5://u1:pa#ss@1.2.3.4:1080#node@eu")
        self.assertIsNotNone(p3)
        assert p3 is not None
        self.assertEqual(
            (p3["host"], p3["port"], p3["username"], p3["password"], p3["label"]),
            ("1.2.3.4", 1080, "u1", "pa#ss", "node@eu"),
        )

    def test_save_capture_cookies_sanitizes_control_chars_and_float_expiry(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aether_v189_ck_") as tmp:
            ck_path = Path(tmp) / "capture.txt"
            with patch("aether_dl.cookies._capture_cookies_path", return_value=ck_path):
                save_capture_cookies(
                    [
                        {"domain": ".fileq.net", "name": "xfss", "value": "abc123", "path": "/", "expires": 1893456000.75},
                        {"domain": "bad\tdomain.net", "name": "evil", "value": "x", "path": "/", "expires": 0},
                        {"domain": "good.net", "name": "bad\nname", "value": "x", "path": "/", "expires": 0},
                    ]
                )
            text = ck_path.read_text(encoding="utf-8")
            self.assertIn("xfss\tabc123", text)
            self.assertIn("\t1893456000\t", text)
            self.assertNotIn("evil", text)
            self.assertNotIn("bad\nname", text)

    def test_pep691_yanked_empty_string_is_skipped(self) -> None:
        files = [
            {"filename": "httpx-0.29.0-py3-none-any.whl", "yanked": ""},
            {"filename": "httpx-0.28.1-py3-none-any.whl", "yanked": False},
        ]
        self.assertEqual(_select_compatible_simple_version("httpx", {"files": files}), "0.28.1")

    def test_resolver_mmss_cooldown_and_host_only_cookie_export(self) -> None:
        cd = parse_host_cooldown_seconds("Please wait 12:30 until your next download.")
        self.assertEqual(cd, 12 * 60 + 30)

        import http.cookiejar

        jar = http.cookiejar.CookieJar()
        c_host_only = http.cookiejar.Cookie(
            version=0, name="ho", value="1", port=None, port_specified=False,
            domain="fileq.net", domain_specified=False, domain_initial_dot=False,
            path="/", path_specified=True, secure=False, expires=None, discard=True,
            comment=None, comment_url=None, rest={}, rfc2109=False,
        )
        c_sub = http.cookiejar.Cookie(
            version=0, name="sub", value="2", port=None, port_specified=False,
            domain=".fileq.net", domain_specified=True, domain_initial_dot=True,
            path="/", path_specified=True, secure=False, expires=None, discard=True,
            comment=None, comment_url=None, rest={}, rfc2109=False,
        )
        jar.set_cookie(c_host_only)
        jar.set_cookie(c_sub)
        fake_client = MagicMock()
        fake_client.cookies = MagicMock(jar=jar)
        hdr = _export_client_cookies(fake_client, "https://fs3.fileq.net/d/file.rar")
        self.assertIn("sub=2", hdr)
        self.assertNotIn("ho=1", hdr)

    def test_bencode_encodes_bool_as_integer(self) -> None:
        self.assertEqual(_bencode_raw(True), b"i1e")
        self.assertEqual(_bencode_raw(False), b"i0e")

    def test_open_folder_missing_extra_filename_opens_save_dir_not_parent(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aether_v189_open_") as tmp:
            save_dir = Path(tmp) / "downloads"
            save_dir.mkdir()
            db = Database(Path(tmp) / "b.db")
            dm = DownloadManager(db, AppSettings(download_dir=str(save_dir), notifications=False))
            bridge = Bridge(MagicMock(), db, dm, dm.settings)
            opened: list[Path] = []
            try:
                with patch("aether_dl.bridge.open_path", side_effect=lambda p: (opened.append(Path(p)), True)[1]):
                    bridge._rpc_open_folder({"path": str(save_dir), "filename": "nonexistent.rar"})
                self.assertEqual(opened, [save_dir])
            finally:
                bridge.shutdown()
                dm.shutdown()
                db.close()


if __name__ == "__main__":
    unittest.main()
