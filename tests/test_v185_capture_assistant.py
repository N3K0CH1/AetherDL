# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Targeted v1.8.5 regression tests for the upgraded Capture Flow Assistant and audit fixes."""

from __future__ import annotations

import errno
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from aether_dl.capture.chromium_manager import ChromiumCaptureManager
from aether_dl.engine.chunk_coordinator import ChunkPoolCoordinator
from aether_dl.fs_io import _InsufficientDiskSpaceError
from aether_dl.net_utils import LoopbackRedirectBlocked, make_http_client, probe_http
from aether_dl.win_window import _resolve_file_uri_to_path, try_handoff_to_running_instance
import httpx
from tests.test_capture_flow import _eval_flow_probe


class CaptureAssistantV185Tests(unittest.TestCase):
    def test_verified_turnstile_resumes_and_clicks_create_download_link(self) -> None:
        """UsersDrive-style page: once Turnstile already holds a verified token, resume and click Create Download Link."""
        html = (
            '<header><form action="/login"><input type="password" name="password"></form></header>'
            '<main>'
            '  <div class="tabs"><a href="#dl" class="tab active">Download link</a><a href="#bb">Code for forums</a></div>'
            '  <form method="POST">'
            '    <input type="hidden" name="op" value="download2">'
            '    <div class="cf-turnstile">'
            '      <input type="hidden" name="cf-turnstile-response" value="0.verified-token-abcdef1234567890">'
            '    </div>'
            '    <button id="downloadbtn" type="submit">Create Download Link →</button>'
            '  </form>'
            '</main>'
        )
        res, clicks = _eval_flow_probe("https://usersdrive.com/utvmq35boa7q", html)
        self.assertIn(res["state"], ("clicked", "cdp_click"))
        self.assertNotEqual(res["state"], "human_gate")
        if res["state"] == "clicked":
            self.assertEqual(len(clicks), 1)
            self.assertIn("Create Download Link", clicks[0]["text"])
        else:
            self.assertIn("Create Download Link", res.get("step", ""))

    def test_unverified_turnstile_stays_human_gate_with_zero_clicks(self) -> None:
        """Unverified Turnstile widget MUST remain state='human_gate' with 0 clicks and forward countdown seconds."""
        html = (
            '<main>'
            '  <svg class="countdown-ring" width="120" height="120"><circle r="50"></circle><text>4</text></svg>'
            '  <form method="POST">'
            '    <div class="cf-turnstile">'
            '      <input type="hidden" name="cf-turnstile-response" value="">'
            '    </div>'
            '    <button id="downloadbtn" type="submit">Create Download Link →</button>'
            '  </form>'
            '</main>'
        )
        res, clicks = _eval_flow_probe("https://usersdrive.com/utvmq35boa7q", html)
        self.assertEqual(res["state"], "human_gate")
        self.assertEqual(clicks, [])
        self.assertEqual(res.get("seconds"), 4)

    def test_verified_recaptcha_hcaptcha_altcha_resume(self) -> None:
        """Verified response tokens for reCAPTCHA, hCaptcha, and Altcha let flow automation resume."""
        token = "verified-response-token-1234567890abcdef"
        widgets = [
            f'<div class="g-recaptcha"><textarea name="g-recaptcha-response">{token}</textarea></div>',
            f'<div class="h-captcha"><textarea name="h-captcha-response">{token}</textarea></div>',
            f'<altcha-widget data-state="verified"><input type="hidden" name="altcha" value="{token}"></altcha-widget>',
        ]
        for widget in widgets:
            html = (
                f'<form method="POST">{widget}'
                '<button id="downloadbtn" type="submit">Download File</button></form>'
            )
            res, _clicks = _eval_flow_probe("https://filehost.example/abc", html)
            self.assertIn(res["state"], ("clicked", "cdp_click"), f"Expected resume for widget: {widget}")

    def test_header_login_password_does_not_trigger_human_gate(self) -> None:
        """A login modal/header password input must NOT cause a false human_gate on a public download page."""
        html = (
            '<header class="top-nav"><form><input type="text" name="user"><input type="password" name="pass"></form></header>'
            '<main><form method="POST"><input type="hidden" name="op" value="download2">'
            '<button id="downloadbtn" type="submit">Create Download Link →</button></form></main>'
        )
        res, _clicks = _eval_flow_probe("https://usersdrive.com/public123", html)
        self.assertNotEqual(res["state"], "human_gate")
        self.assertIn(res["state"], ("clicked", "cdp_click"))

    def test_countdown_live_text_priority_and_svg_ring_and_formats(self) -> None:
        """Countdown reads live text before stale data-seconds, respects 0 completion, and parses SVG/verbal/mm:ss."""
        # 1) Stale data-seconds="30" while visible text already reached 0 -> must NOT report countdown=30
        html_done = (
            '<span class="seconds" data-seconds="30">0</span>'
            '<button id="downloadbtn" type="submit">Download File</button>'
        )
        res_done, _ = _eval_flow_probe("https://host.example/done", html_done)
        self.assertNotEqual(res_done["state"], "countdown")

        # 2) Circular SVG ring with <text>4</text>
        html_svg = (
            '<div class="timer-wrap"><svg width="100" height="100"><circle r="45"></circle><text>4</text></svg></div>'
            '<button id="downloadbtn" disabled="disabled">Create Download Link</button>'
        )
        res_svg, _ = _eval_flow_probe("https://usersdrive.com/ring", html_svg)
        self.assertEqual(res_svg["state"], "countdown")
        self.assertEqual(res_svg["seconds"], 4)

        # 3) Verbal "1 minute 29 seconds"
        html_verbal = '<div class="countdown">Ready in 1 minute 29 seconds</div>'
        res_verbal, _ = _eval_flow_probe("https://host.example/wait", html_verbal)
        self.assertEqual(res_verbal["state"], "countdown")
        self.assertEqual(res_verbal["seconds"], 89)

        # 4) mm:ss format "01:15"
        html_mmss = '<div class="timer">01:15</div>'
        res_mmss, _ = _eval_flow_probe("https://host.example/mmss", html_mmss)
        self.assertEqual(res_mmss["state"], "countdown")
        self.assertEqual(res_mmss["seconds"], 75)

    def test_share_tab_download_link_is_not_clicked(self) -> None:
        """A 'Download link' share-code tab (paired with Code for forums / HTML code) must NEVER be clicked."""
        html = (
            '<div class="share-tabs">'
            '  <a href="#tab-link" class="nav-link active">Download link</a>'
            '  <a href="#tab-bb" class="nav-link">Code for forums</a>'
            '  <a href="#tab-html" class="nav-link">HTML code</a>'
            '</div>'
            '<pre>https://usersdrive.com/abc.html</pre>'
        )
        res, clicks = _eval_flow_probe("https://usersdrive.com/abc", html)
        self.assertEqual(res["state"], "idle")
        self.assertEqual(clicks, [])


class AuditFixesV185Tests(unittest.TestCase):
    def test_chromium_launch_args_suppress_crash_bubble_and_keep_loopback_bypass(self) -> None:
        """Chromium launch args suppress 'Restore pages?' bubble and bypass localhost without '<-loopback>'."""
        cm = ChromiumCaptureManager(bridge=object())
        with tempfile.TemporaryDirectory() as td:
            args = cm._build_chromium_launch_args(
                Path(td),
                9222,
                headless=False,
                proxy_server_arg="http://127.0.0.1:18080",
            )
            self.assertIn("--hide-crash-restore-bubble", args)
            self.assertIn("--disable-session-crashed-bubble", args)
            self.assertIn("--proxy-bypass-list=localhost;127.0.0.1;[::1]", args)
            self.assertNotIn("--proxy-bypass-list=<-loopback>", args)

    def test_resolve_file_uri_two_slash_windows_drive(self) -> None:
        """`file://C:/Users/Alice/test.torrent` must resolve to `C:\\Users\\Alice\\test.torrent`, not UNC `\\\\C:...`."""
        resolved = _resolve_file_uri_to_path("file://C:/Users/Alice/test.torrent")
        self.assertEqual(str(resolved), r"C:\Users\Alice\test.torrent")
        self.assertFalse(str(resolved).startswith(r"\\"))

    def test_handoff_resolves_relative_existing_file_arg(self) -> None:
        """IPC handoff resolves relative local file paths against the caller's cwd before sending JSON."""
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            rel_file = td_path / "links.txt"
            rel_file.write_text("https://example.com/file.zip\n", encoding="utf-8")
            inst_file = td_path / "instance.json"
            inst_file.write_text(json.dumps({"port": 49152, "token": "tok123"}), encoding="utf-8")

            captured_bodies: list[bytes] = []

            class _FakeResp:
                status = 200

                def read(self, _n: int = 4096) -> bytes:
                    return b'{"ok": true}'

            class _FakeConn:
                def __init__(self, *_a: object, **_kw: object) -> None:
                    pass

                def request(self, _m: str, _p: str, body: bytes = b"", headers: dict[str, str] | None = None) -> None:
                    captured_bodies.append(body)

                def getresponse(self) -> _FakeResp:
                    return _FakeResp()

                def close(self) -> None:
                    pass

            old_cwd = os.getcwd()
            try:
                os.chdir(td)
                with patch("aether_dl.win_window.http.client.HTTPConnection", _FakeConn):
                    ok = try_handoff_to_running_instance(
                        ["aether-dl", "links.txt", "https://example.com/a.bin"],
                        instance_path=inst_file,
                    )
            finally:
                os.chdir(old_cwd)

            self.assertTrue(ok)
            self.assertEqual(len(captured_bodies), 1)
            payload = json.loads(captured_bodies[0].decode("utf-8"))
            self.assertEqual(payload["args"][0], str(rel_file.resolve()))
            self.assertEqual(payload["args"][1], "https://example.com/a.bin")

    def test_chunk_coordinator_enospc_no_buffer_error(self) -> None:
        """ChunkPoolCoordinator.flush_coalesced_buffer raises _InsufficientDiskSpaceError (never BufferError) on ENOSPC."""
        chunks = [{"id": 0, "start": 0, "end": 65535, "current": 0}]
        coord = ChunkPoolCoordinator(chunks, initial_workers=[0])
        wbuf = bytearray(b"A" * 4096)

        def _fake_pwrite_enospc(
            _fd: int,
            _view: memoryview,
            _pos: int,
            fallback_lock: threading.Lock | None = None,
        ) -> None:
            _ = fallback_lock
            raise OSError(errno.ENOSPC, "No space left on device")

        with patch("aether_dl.engine.chunk_coordinator._pwrite_all", _fake_pwrite_enospc):
            with patch("aether_dl.engine.chunk_coordinator._resolve_facade_attr", return_value=_fake_pwrite_enospc):
                with self.assertRaises(_InsufficientDiskSpaceError):
                    coord.flush_coalesced_buffer(
                        fd=-1,
                        chunk_idx=0,
                        pos=0,
                        wbuf=wbuf,
                        io_fallback_lock=threading.Lock(),
                    )
        # wbuf must be cleared safely after memoryview release (no BufferError) and in_flight_end cleaned up
        self.assertEqual(len(wbuf), 0)
        self.assertNotIn(0, coord.in_flight_end)

    def test_remote_to_loopback_redirect_blocked_before_connect(self) -> None:
        """make_http_client & probe_http block remote -> loopback redirects BEFORE sending a request to 127.0.0.1."""
        seen_hosts: list[str] = []

        def _handler(req: httpx.Request) -> httpx.Response:
            seen_hosts.append(req.url.host or "")
            if req.url.host == "remote.example":
                return httpx.Response(302, headers={"Location": "http://127.0.0.1:8080/api/v2/auth/login"})
            return httpx.Response(200, text="should never be reached")

        transport = httpx.MockTransport(_handler)
        with make_http_client(
            target_url="https://remote.example/dl",
            transport=transport,
            follow_redirects=True,
        ) as cli:
            with self.assertRaises(LoopbackRedirectBlocked):
                probe_http("https://remote.example/dl", client=cli)
        # The local loopback endpoint must NEVER have been contacted
        self.assertEqual(seen_hosts, ["remote.example"])

    def test_hidden_modal_turnstile_and_pie_ring_and_recaptcha_input_compat(self) -> None:
        """Hidden login Turnstile does not poison visible verified widget; .pie-timer & input g-recaptcha-response work."""
        token = "0.verified-turnstile-compat-token-1234567890"
        html_hidden_dup = (
            '<div class="login-modal" style="display:none"><div class="cf-turnstile">'
            '  <input type="hidden" name="cf-turnstile-response" value=""></div></div>'
            '<main><form method="POST">'
            '  <iframe src="https://challenges.cloudflare.com/cdn-cgi/challenge-platform/t"></iframe>'
            f'  <div class="widget-wrap"><input type="hidden" name="cf-turnstile-response" value="{token}"></div>'
            '  <button id="downloadbtn" type="submit">Create Download Link →</button>'
            '</form></main>'
        )
        res_dup, _ = _eval_flow_probe("https://usersdrive.com/dup", html_hidden_dup)
        self.assertIn(res_dup["state"], ("clicked", "cdp_click"))

        html_compat = (
            '<form method="POST">'
            f'  <div class="g-recaptcha"><input type="hidden" name="g-recaptcha-response" value="{token}"></div>'
            '  <button id="downloadbtn" type="submit">Download File</button>'
            '</form>'
        )
        res_compat, _ = _eval_flow_probe("https://host.example/compat", html_compat)
        self.assertIn(res_compat["state"], ("clicked", "cdp_click"))

        html_pie = (
            '<div class="pie-timer"><span>6</span></div>'
            '<button id="downloadbtn" disabled="disabled">Create Download Link</button>'
        )
        res_pie, _ = _eval_flow_probe("https://usersdrive.com/pie", html_pie)
        self.assertEqual(res_pie["state"], "countdown")
        self.assertEqual(res_pie["seconds"], 6)


if __name__ == "__main__":
    unittest.main()
