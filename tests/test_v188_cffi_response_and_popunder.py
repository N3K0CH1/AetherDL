# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Regression tests for v1.8.8:
- Chrome-TLS (`curl_cffi`) probing, Stream-First, and multi-chunk Range promotion
- CDP `Fetch` `Response`-stage download interception & Chromium header forwarding
- Popunder click-retry correlation, primary-tab refocus, and localized ad-overlay peeling
"""

from __future__ import annotations

import http.server
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

from aether_dl.capture.chromium_manager import ChromiumCaptureManager
from aether_dl.capture.js_loader import ANTI_OVERLAY_POPUP_GUARD_JS, FLOW_ASSISTANT_PROBE_JS
from aether_dl.capture.policy import classify_cdp_response_download
from aether_dl.database import Database
from aether_dl.downloader import DownloadManager
from aether_dl.models import AppSettings, DownloadItem
from aether_dl.net_utils import (
    CurlCffiHttpClient,
    LoopbackRedirectBlocked,
    has_curl_cffi,
    make_cffi_http_client,
    probe_http,
)


class _TlsGatedPayloadServer:
    """Loopback HTTP server that rejects plain httpx probes/GETs (simulating Cloudflare/JA3 403 or HTML)
    and serves full 200/206 Range bytes once requests come through a Chrome-TLS client."""

    def __init__(self, payload: bytes, *, reject_mode: str = "403") -> None:
        self.payload = payload
        self.reject_mode = reject_mode
        self.range_hits = 0
        self.head_hits = 0
        self.get_hits = 0
        self.lock = threading.Lock()
        server_ref = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args: Any) -> None:
                pass

            def _is_cffi_allowed(self) -> bool:
                return (self.headers.get("X-Test-Cffi") or "") == "1"

            def do_HEAD(self) -> None:
                with server_ref.lock:
                    server_ref.head_hits += 1
                if not self._is_cffi_allowed():
                    if server_ref.reject_mode == "html":
                        self.send_response(200)
                        self.send_header("Content-Type", "text/html; charset=utf-8")
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                    else:
                        self.send_response(403)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Disposition", 'attachment; filename="G-RJ01555449-OB.rar"')
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Length", str(len(server_ref.payload)))
                self.end_headers()

            def do_GET(self) -> None:
                with server_ref.lock:
                    server_ref.get_hits += 1
                if not self._is_cffi_allowed():
                    if server_ref.reject_mode == "html":
                        body = b"<html><title>Just a moment...</title><body>Checking browser</body></html>"
                        self.send_response(200)
                        self.send_header("Content-Type", "text/html; charset=utf-8")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                    else:
                        body = b"Forbidden (non-browser TLS)"
                        self.send_response(403)
                        self.send_header("Content-Type", "text/plain")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                    return

                rng = self.headers.get("Range") or ""
                total = len(server_ref.payload)
                if rng.startswith("bytes="):
                    spec = rng[6:].split(",", 1)[0].strip()
                    s_str, e_str = spec.split("-", 1)
                    start = int(s_str) if s_str else 0
                    end = int(e_str) if e_str else (total - 1)
                    end = min(end, total - 1)
                    chunk = server_ref.payload[start : end + 1]
                    with server_ref.lock:
                        server_ref.range_hits += 1
                    self.send_response(206)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Disposition", 'attachment; filename="G-RJ01555449-OB.rar"')
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
                    self.send_header("Content-Length", str(len(chunk)))
                    self.end_headers()
                    self.wfile.write(chunk)
                    return

                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Disposition", 'attachment; filename="G-RJ01555449-OB.rar"')
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Length", str(total))
                self.end_headers()
                # Stream in slices so Stream-First Connection 1 Range probe runs while Connection 0 streams
                step = 65536
                for off in range(0, total, step):
                    try:
                        self.wfile.write(server_ref.payload[off : off + step])
                        self.wfile.flush()
                    except OSError:
                        break

        class QuietServer(http.server.ThreadingHTTPServer):
            def handle_error(self, *_args: Any) -> None:
                pass

        self._srv = QuietServer(("127.0.0.1", 0), Handler)
        self.port = self._srv.server_address[1]
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/fileq-node/opaque-token"

    def __enter__(self) -> "_TlsGatedPayloadServer":
        self._thread.start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self._srv.shutdown()
        self._srv.server_close()


def _make_tagged_cffi_client(**kw: Any) -> CurlCffiHttpClient:
    hdrs = dict(kw.get("headers") or {})
    hdrs["X-Test-Cffi"] = "1"
    kw["headers"] = hdrs
    return make_cffi_http_client(**kw)


class TestCffiProbeAndMultiChunk(unittest.TestCase):
    @unittest.skipUnless(has_curl_cffi(), "curl_cffi wheel not installed in test environment")
    def test_probe_http_promotes_to_cffi_on_403_and_html(self) -> None:
        payload = b"A" * 2048
        for mode in ("403", "html"):
            with _TlsGatedPayloadServer(payload, reject_mode=mode) as srv:
                with patch("aether_dl.net_utils.make_cffi_http_client", side_effect=_make_tagged_cffi_client):
                    info = probe_http(srv.url, allow_cffi_fallback=True)
                self.assertEqual(info["status_code"], 200)
                self.assertTrue(info["supports_range"], f"mode={mode} should prove range via curl_cffi")
                self.assertTrue(info.get("used_cffi_tls"), f"mode={mode} should tag used_cffi_tls")
                self.assertEqual(info["filename"], "G-RJ01555449-OB.rar")
                self.assertEqual(info["content_length"], len(payload))

    @unittest.skipUnless(has_curl_cffi(), "curl_cffi wheel not installed in test environment")
    def test_stream_first_promotes_html_and_403_to_cffi_multichunk(self) -> None:
        # 2.5 MiB payload (> CHUNK_THRESHOLD_BYTES = 1 MiB) so Stream-First dynamically splits into multi-chunk
        payload = (b"AetherDL-FileQ-ChunkTest-0123456789ABCDEF" * 66000)[: 2621440]
        for mode in ("html", "403"):
            with tempfile.TemporaryDirectory() as tmp:
                db = Database(Path(tmp) / "test.db")
                settings = AppSettings(download_dir=tmp, chunks_per_download=4, max_concurrent=2)
                mgr = DownloadManager(db, settings)
                try:
                    with _TlsGatedPayloadServer(payload, reject_mode=mode) as srv:
                        item = DownloadItem(
                            url="https://fileq.net/13x2ajgtsjhe",
                            resolved_url=srv.url,
                            filename="capture_download",
                            save_dir=tmp,
                            engine="http",
                            quality_label="Captured",
                            supports_range=False,
                        )
                        mgr._items[item.id] = item
                        db.upsert_download(item)
                        verdicts: list[tuple[bool, str]] = []
                        mgr.register_preintercept_verdict(item.id, lambda ok, r: verdicts.append((ok, r)))

                        with patch(
                            "aether_dl.engine.http_multichunk.make_cffi_http_client",
                            side_effect=_make_tagged_cffi_client,
                        ):
                            out_path = mgr._download_http(item.id, threading.Event(), threading.Event())

                        self.assertTrue(out_path.exists())
                        self.assertEqual(out_path.read_bytes(), payload)
                        self.assertTrue(verdicts and verdicts[0][0] is True, f"mode={mode} verdict should be True")
                        self.assertGreaterEqual(srv.range_hits, 1, f"mode={mode} should run parallel Range workers via curl_cffi")
                        self.assertTrue(mgr._should_use_cffi_tls(srv.url))
                finally:
                    mgr.shutdown()
                    db.close()

    @unittest.skipUnless(has_curl_cffi(), "curl_cffi wheel not installed in test environment")
    def test_cffi_client_blocks_remote_to_loopback_ssrf(self) -> None:
        fake_resp = MagicMock()
        fake_resp.status_code = 302
        fake_resp.url = "https://remote-cdn.example/dl"
        fake_resp.headers = {"location": "http://127.0.0.1:8080/internal"}
        fake_sess = MagicMock()
        fake_sess.get.return_value = fake_resp

        cli = make_cffi_http_client(target_url="https://remote-cdn.example/dl")
        cli._sess = fake_sess
        with self.assertRaises(LoopbackRedirectBlocked):
            cli.stream("GET", "https://remote-cdn.example/dl")
        fake_resp.close.assert_called()


class TestCdpResponseInterceptionAndHeaders(unittest.TestCase):
    def test_classify_cdp_response_download_rules(self) -> None:
        att = classify_cdp_response_download(
            "https://node7.unknownhost.io/abc123",
            200,
            [
                {"name": "Content-Type", "value": "application/octet-stream"},
                {"name": "Content-Disposition", "value": 'attachment; filename="archive.rar"'},
                {"name": "Content-Length", "value": "10485760"},
                {"name": "Accept-Ranges", "value": "bytes"},
            ],
        )
        self.assertTrue(att["is_download"])
        self.assertEqual(att["filename"], "archive.rar")
        self.assertEqual(att["content_length"], 10485760)
        self.assertTrue(att["supports_range"])

        html = classify_cdp_response_download(
            "https://fileq.net/13x2ajgtsjhe",
            200,
            [{"name": "Content-Type", "value": "text/html; charset=utf-8"}],
        )
        self.assertFalse(html["is_download"])

        post_resp = classify_cdp_response_download(
            "https://fileq.net/13x2ajgtsjhe",
            200,
            [{"name": "Content-Disposition", "value": 'attachment; filename="a.rar"'}],
            method="POST",
        )
        self.assertFalse(post_resp["is_download"])

        redir = classify_cdp_response_download(
            "https://fileq.net/go",
            302,
            [{"name": "Location", "value": "https://cdn.fileq.net/file.rar"}],
        )
        self.assertFalse(redir["is_download"])

    def test_cdp_response_stage_intercepts_and_uses_continue_response_on_false_verdict(self) -> None:
        sent: list[tuple[str, dict[str, Any]]] = []

        class FakeWs:
            _closed = False

            def send(self, method: str, params: dict[str, Any], **_kw: Any) -> None:
                sent.append((method, params))

            def call(self, method: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
                if method == "Storage.getCookies":
                    return {"cookies": []}
                return {}

        class FakeDownloader:
            def __init__(self) -> None:
                self.cbs: dict[str, Any] = {}

            def register_preintercept_verdict(self, did: str, cb: Any) -> None:
                self.cbs[did] = cb

            def clear_preintercept_verdict(self, did: str) -> None:
                self.cbs.pop(did, None)

            def enqueue_items(self, items: list[Any]) -> None:
                cb = self.cbs.get(items[0].id)
                if cb:
                    cb(False, "single_use")

            def force_start(self, _did: str) -> None:
                pass

        bridge = MagicMock()
        bridge.settings = AppSettings(download_dir=tempfile.gettempdir(), auto_extract=False)
        bridge.downloader = FakeDownloader()

        mgr = ChromiumCaptureManager(bridge)
        mgr._ws = FakeWs()
        mgr._session_seq = 1
        mgr._primary_target_id = "T1"
        mgr._context = {"orig_url": "https://opaque-host-v188.example/13x2ajgtsjhe", "save_dir": tempfile.gettempdir()}
        mgr._current_url = "https://opaque-host-v188.example/13x2ajgtsjhe"

        done_ev = threading.Event()
        orig_handler = mgr._handle_preintercept_download

        def _wrapped(*a: Any, **kw: Any) -> None:
            try:
                orig_handler(*a, **kw)
            finally:
                done_ev.set()

        with patch.object(mgr, "_handle_preintercept_download", side_effect=_wrapped), patch.object(
            mgr, "_start_flow_assistant"
        ):
            mgr._on_cdp_event(
                "Fetch.requestPaused",
                {
                    "requestId": "REQ-RESP-1",
                    "frameId": "T1",
                    "request": {
                        "url": "https://opaque-storage.example/blob/xyz",
                        "method": "GET",
                        "headers": {"Sec-CH-UA": '"Chromium";v="131"', "Accept-Language": "en-US"},
                    },
                    "responseStatusCode": 200,
                    "responseHeaders": [
                        {"name": "Content-Disposition", "value": 'attachment; filename="G-RJ01555449-OB.rar"'},
                        {"name": "Content-Type", "value": "application/octet-stream"},
                        {"name": "Content-Length", "value": "2097152"},
                        {"name": "Accept-Ranges", "value": "bytes"},
                    ],
                },
            )
            self.assertTrue(done_ev.wait(timeout=3.0))

        # On negative verdict at Response stage, MUST call Fetch.continueResponse (not continueRequest)
        self.assertIn(("Fetch.continueResponse", {"requestId": "REQ-RESP-1"}), sent)
        self.assertNotIn(("Fetch.continueRequest", {"requestId": "REQ-RESP-1"}), sent)

    def test_download_begin_forwards_browser_headers_and_marks_cffi_host(self) -> None:
        bridge = MagicMock()
        bridge.settings = AppSettings(download_dir=tempfile.gettempdir(), auto_extract=False, premium_multi_chunk=False)
        mgr = ChromiumCaptureManager(bridge)
        mgr._ws = MagicMock(_closed=False)
        mgr._user_agent = "Mozilla/5.0 Chrome/131"
        dl_url = "https://cdn9.fileq.net/d/token123/game.rar"
        mgr._recent_req_headers[dl_url] = {
            "Sec-CH-UA": '"Google Chrome";v="131"',
            "Sec-Fetch-Site": "same-site",
            "Accept-Language": "de-DE,de;q=0.9",
            "Referer": "https://fileq.net/13x2ajgtsjhe",
        }
        cap_state = {
            "id": "guid-1",
            "orig_url": "https://fileq.net/13x2ajgtsjhe",
            "final_url": dl_url,
            "referer": "https://fileq.net/13x2ajgtsjhe",
            "filename": "game.rar",
            "save_dir": Path(tempfile.gettempdir()),
            "grabbed_id": "",
            "replace_download_id": "",
            "route_id": "direct",
            "route_label": "",
            "proxy_url": "",
            "total_bytes": 0,
            "bytes_received": 0,
            "finished_early": False,
            "cancelled": False,
            "part_path": None,
            "session_seq": 1,
        }
        captured_probe_hdrs: dict[str, str] = {}

        def _fake_probe(u: str, *, extra_headers: dict[str, str] | None = None, **_kw: Any) -> dict[str, Any]:
            captured_probe_hdrs.update(extra_headers or {})
            return {
                "status_code": 200,
                "resolved_url": u,
                "content_length": 5000000,
                "supports_range": True,
                "is_html": False,
                "has_content_disposition": True,
                "filename": "game.rar",
                "used_cffi_tls": True,
            }

        with patch.object(mgr, "_export_cookies", return_value=[]), patch(
            "aether_dl.capture.chromium_manager._probe_with_optional_proxy", side_effect=_fake_probe
        ), patch.object(mgr, "close_window"):
            mgr._handle_download_begin(cap_state)

        # Sec-CH-UA* is sanitized (HeadlessChrome -> Google Chrome) and forwarded to keep Client Hints coherent with Chrome UA
        self.assertEqual(captured_probe_hdrs.get("Sec-CH-UA"), '"Google Chrome";v="131"')
        self.assertEqual(captured_probe_hdrs.get("Sec-Fetch-Site"), "same-site")
        self.assertEqual(captured_probe_hdrs.get("Accept-Language"), "de-DE,de;q=0.9")
        bridge.downloader.mark_cffi_tls_host.assert_called_once_with(
            "https://fileq.net/13x2ajgtsjhe", dl_url, dl_url
        )
        bridge.downloader.enqueue_items.assert_called_once()
        enqueued = bridge.downloader.enqueue_items.call_args[0][0][0]
        self.assertEqual(enqueued.engine, "http")
        self.assertTrue(enqueued.supports_range)


class TestPopunderRetryAndOverlayPeeling(unittest.TestCase):
    def test_cdp_blocked_popup_refocuses_primary_and_notifies_probe(self) -> None:
        sent: list[tuple[str, dict[str, Any], str]] = []

        class FakeWs:
            _closed = False

            def send(self, method: str, params: dict[str, Any], *, session_id: str = "") -> None:
                sent.append((method, params, session_id))

        bridge = MagicMock()
        mgr = ChromiumCaptureManager(bridge)
        mgr._ws = FakeWs()
        mgr._primary_target_id = "PRIMARY_T1"
        mgr._primary_session_id = "SESSION_S1"
        mgr._context = {"orig_url": "https://fileq.net/13x2ajgtsjhe"}
        mgr._stuck_ticks = 4
        mgr._last_click_ts = time.monotonic()

        mgr._on_cdp_event(
            "Target.targetCreated",
            {"targetInfo": {"type": "page", "targetId": "POPUP_AD", "url": "https://evil-popunder-ad.biz/offer"}},
        )

        methods = [m for m, _, _ in sent]
        self.assertIn("Target.closeTarget", methods)
        self.assertIn("Target.activateTarget", methods)
        self.assertIn("Runtime.evaluate", methods)
        self.assertEqual(mgr._stuck_ticks, 0)
        self.assertLessEqual(mgr._next_poll_interval, 0.5)
        self.assertGreater(mgr._last_popup_blocked_ts, 0.0)
        activate_call = next(p for m, p, _ in sent if m == "Target.activateTarget")
        self.assertEqual(activate_call["targetId"], "PRIMARY_T1")
        eval_call = next((p, s) for m, p, s in sent if m == "Runtime.evaluate")
        self.assertEqual(eval_call[1], "SESSION_S1")
        self.assertIn("__aetherPopupBlockedAt", eval_call[0]["expression"])

    def _run_js_probe_test(self, script_body: str) -> dict[str, Any]:
        """Execute a self-contained JS test harness against real JavaScriptCore 6.0 (Linux) or Node.js."""
        try:
            import gi

            gi.require_version("JavaScriptCore", "6.0")
            from gi.repository import JavaScriptCore as JSC

            ctx = JSC.Context()
            val = ctx.evaluate(script_body, len(script_body.encode("utf-8")))
            exc = ctx.get_exception()
            self.assertIsNone(exc, f"JSC exception: {exc.get_message() if exc else None}")
            return json.loads(val.to_string())
        except Exception:
            import shutil
            import subprocess

            node = shutil.which("node")
            if not node:
                self.skipTest("Neither JavaScriptCore 6.0 nor Node.js available")
            proc = subprocess.run(
                [node],
                input=f"console.log({script_body});\n",
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=True,
            )
            return json.loads(proc.stdout.strip())

    def test_flow_probe_retries_after_popunder_and_caps_at_3_clicks(self) -> None:
        probe_src = json.dumps(FLOW_ASSISTANT_PROBE_JS)
        guard_src = json.dumps(ANTI_OVERLAY_POPUP_GUARD_JS)
        harness = f"""(() => {{
          let fakeNow = 1000000;
          Date.now = () => fakeNow;
          const attrs = new Map();
          const btn = {{
            tagName: 'BUTTON',
            id: 'downloadbtn',
            className: 'btn-download',
            innerText: 'Create Download Link',
            textContent: 'Create Download Link',
            disabled: false,
            style: {{}},
            clicks: 0,
            getAttribute(k) {{ return attrs.has(k) ? attrs.get(k) : null; }},
            setAttribute(k, v) {{ attrs.set(k, String(v)); }},
            hasAttribute(k) {{ return attrs.has(k); }},
            getBoundingClientRect() {{ return {{ left: 100, top: 200, right: 320, bottom: 250, width: 220, height: 50 }}; }},
            scrollIntoView() {{}},
            closest() {{ return null; }},
            contains(o) {{ return o === btn; }},
            matches() {{ return false; }},
            querySelector() {{ return null; }},
            click() {{ this.clicks++; }}
          }};
          const overlayStyle = {{ position: 'absolute', opacity: '1', backgroundColor: 'rgba(0, 0, 0, 0)', pointerEvents: 'auto', display: 'block', visibility: 'visible' }};
          const adOverlay = {{
            tagName: 'DIV',
            id: 'ad-shield',
            className: 'pop-cover',
            innerText: '',
            textContent: '',
            style: {{
              setProperty(k, v) {{ overlayStyle[k === 'pointer-events' ? 'pointerEvents' : k] = v; }}
            }},
            getAttribute() {{ return null; }},
            setAttribute() {{}},
            getBoundingClientRect() {{ return {{ left: 95, top: 195, right: 325, bottom: 255, width: 230, height: 60 }}; }},
            contains() {{ return false; }},
            matches() {{ return false; }},
            querySelector() {{ return null; }}
          }};
          const loc = {{ href: 'https://fileq.net/13x2ajgtsjhe', hostname: 'fileq.net', pathname: '/13x2ajgtsjhe', origin: 'https://fileq.net' }};
          globalThis.window = globalThis;
          window.location = loc;
          window.innerWidth = 1040;
          window.innerHeight = 760;
          window.__aetherCdpTrustedClick = true;
          window.addEventListener = () => {{}};
          window.open = () => ({{ opened: true }});
          window.getComputedStyle = (el) => el === adOverlay ? overlayStyle : ({{ display: 'block', visibility: 'visible', opacity: '1', pointerEvents: 'auto', position: 'static', backgroundColor: 'rgb(20,20,20)' }});
          const op2Input = {{
            tagName: 'INPUT',
            getAttribute(k) {{ return k === 'name' ? 'op' : (k === 'value' ? 'download2' : null); }},
            value: 'download2',
            closest() {{ return null; }},
          }};
          globalThis.document = {{
            URL: loc.href,
            readyState: 'complete',
            body: {{ innerText: 'File ready for download', textContent: 'File ready for download' }},
            documentElement: {{ clientWidth: 1040, clientHeight: 760 }},
            addEventListener() {{}},
            querySelectorAll(sel) {{
              if (sel.includes('captcha') || sel.includes('turnstile') || sel.includes('challenge') || sel.includes('altcha') || sel.includes('iframe')) return [];
              if (sel.includes('value="download2"')) return [op2Input];
              if (sel.includes('downloadbtn')) return [btn];
              return [];
            }},
            querySelector(sel) {{
              if (sel.includes('captcha') || sel.includes('turnstile') || sel.includes('challenge') || sel.includes('altcha') || sel.includes('iframe')) return null;
              if (sel.includes('value="download2"')) return op2Input;
              if (sel.includes('downloadbtn')) return btn;
              return null;
            }},
            elementFromPoint() {{
              return overlayStyle.pointerEvents === 'none' ? btn : adOverlay;
            }}
          }};
          btn.ownerDocument = document;
          adOverlay.ownerDocument = document;
          globalThis.URL = function(raw, base) {{
            const s = String(raw || '');
            const m = s.match(/^https?:\\/\\/([^\\/?#]+)([^?#]*)(\\?[^#]*)?/i);
            const host = m ? m[1] : 'fileq.net';
            return {{ href: s, hostname: host, pathname: (m && m[2]) || '/', search: (m && m[3]) || '' }};
          }};

          // Install anti_overlay_guard
          eval({guard_src});
          const runProbe = () => JSON.parse(eval({probe_src}));

          // 1. First probe peels the button-sized transparent ad overlay and clicks via CDP
          const r1 = runProbe();
          const overlayPeeled = overlayStyle.pointerEvents === 'none';

          // 2. Immediate re-probe (100ms later, no popup yet) waits as already_clicked
          fakeNow += 100;
          const r2 = runProbe();

          // 3. Popunder script tries window.open to ad host -> anti_overlay_guard blocks & stamps __aetherPopupBlockedAt
          const wBlocked = window.open('https://popads.net/click?id=1', '_blank');
          fakeNow += 400; // total 500ms since click 1 (>= 350ms popup retry cooldown)
          const r3 = runProbe();

          // 4. Silent no-op swallow: after 5100ms (>= 5000ms settle window) with static DOM, bounded retry #3 fires
          fakeNow += 5100;
          const r4 = runProbe();

          // 5. Hard cap at 3 clicks: even 5000ms later, click #4 is refused (already_clicked)
          fakeNow += 5000;
          const r5 = runProbe();

          return JSON.stringify({{
            r1: r1.state,
            overlayPeeled,
            r2: r2.state,
            wBlockedNull: wBlocked === null,
            r3: r3.state,
            r4: r4.state,
            r5: r5.state,
            clickCount: attrs.get('data-aether-click-count')
          }});
        }})()"""
        res = self._run_js_probe_test(harness)
        self.assertEqual(res["r1"], "cdp_click")
        self.assertTrue(res["overlayPeeled"], "Localized transparent ad overlay over CTA must be neutralized")
        self.assertEqual(res["r2"], "already_clicked")
        self.assertTrue(res["wBlockedNull"])
        self.assertEqual(res["r3"], "cdp_click", "Blocked popup must unlock immediate bounded retry click")
        self.assertEqual(res["r4"], "cdp_click", "Static unchanged DOM after settle window must allow retry #3")
        self.assertEqual(res["r5"], "already_clicked", "Hard cap at 3 clicks must prevent infinite click loops")
        self.assertEqual(res["clickCount"], "3")


if __name__ == "__main__":
    unittest.main()
