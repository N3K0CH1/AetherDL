# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""v1.6.x tests for MEGA proxy/509 exact prefix resume & adaptive chunks, HostCooldownDetected, yt-dlp proxy, and BitTorrent RPC/libtorrent tuning."""

from __future__ import annotations

import hashlib
import http.server
import json
import os
import re
import struct
import sys
import tempfile
import threading
import types
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import httpx
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

import aether_dl.host_resolvers as hr_mod
import aether_dl.link_analyzer as la_mod
import aether_dl.mega_engine as mega_mod
import aether_dl.torrent_engine as te_mod
from aether_dl.downloader import TokenBucketLimiter
from aether_dl.host_resolvers import (
    HostCooldownDetected,
    parse_host_cooldown_seconds,
    resolve_file_host,
)
from aether_dl.mega_engine import (
    MEGA_STREAM_CHUNK_BASE,
    MEGA_STREAM_CHUNK_MAX,
    MEGA_STREAM_CHUNK_MID,
    MEGA_STREAM_CHUNK_THROTTLED,
    MegaQuotaExceeded,
    download_mega_file,
    make_ctr_decryptor,
    mega_b64encode,
    resolve_mega_file,
    resolve_mega_folder,
)
from aether_dl.models import GrabbedItem
from aether_dl.torrent_engine import (
    Aria2RpcManager,
    LibtorrentSessionManager,
    QBittorrentRpcManager,
    TransmissionRpcManager,
)
from tests.helpers import local_http_server


def _build_mega_key_and_attr(filename: str) -> tuple[bytes, bytes, bytes, str, str]:
    """Construct a valid 32-byte MEGA file key, (aes_key, nonce), base64 key, and encrypted 'at' attribute."""
    aes_key = os.urandom(16)
    nonce = os.urandom(8)
    meta_mac = b"\x12\x34\x56\x78\x9a\xbc\xde\xf0"
    aes_w = struct.unpack(">4I", aes_key)
    nonce_w = struct.unpack(">2I", nonce)
    mac_w = struct.unpack(">2I", meta_mac)
    raw_key = struct.pack(
        ">8I",
        aes_w[0] ^ nonce_w[0],
        aes_w[1] ^ nonce_w[1],
        aes_w[2] ^ mac_w[0],
        aes_w[3] ^ mac_w[1],
        nonce_w[0],
        nonce_w[1],
        mac_w[0],
        mac_w[1],
    )
    attr_plain = b"MEGA" + json.dumps({"n": filename}).encode("utf-8")
    attr_plain += b"\x00" * ((16 - len(attr_plain) % 16) % 16)
    enc_cbc = Cipher(algorithms.AES(aes_key), modes.CBC(b"\x00" * 16)).encryptor()
    at_b64 = mega_b64encode(enc_cbc.update(attr_plain) + enc_cbc.finalize())
    return raw_key, aes_key, nonce, mega_b64encode(raw_key), at_b64


class SpeedAndResolversV160Tests(unittest.TestCase):
    def test_mega_parallel_proxy_509_prefix_preservation_and_seamless_second_proxy_resume(self) -> None:
        """Parallel MEGA transfer over Proxy 1 preserves exact non-16B-aligned prefix on mid-file HTTP 509,
        then resumes seamlessly over Proxy 2 with zero re-downloaded bytes and exact SHA-256 match."""
        _raw_key, aes_key, nonce, key_b64, at_b64 = _build_mega_key_and_attr("release_bundle.bin")
        # 2.5 MiB + 113 bytes (non-block-aligned total & non-block-aligned 509 cutoff!)
        total_len = (2 * 1024 * 1024) + (512 * 1024) + 113
        plaintext = os.urandom(total_len)
        enc_ctr, _ = make_ctr_decryptor(aes_key, nonce, offset=0)
        ciphertext = enc_ctr.update(plaintext) + enc_ctr.finalize()
        expected_sha256 = hashlib.sha256(plaintext).hexdigest()

        mega_url = f"https://mega.nz/file/TestId99#{key_b64}"
        cutoff_prefix = 333_333  # 333333 % 16 == 5 (tests mid-AES-block CTR resume!)

        client_creations: list[dict[str, Any]] = []
        route1_ranges: list[tuple[int, int]] = []
        route2_ranges: list[tuple[int, int]] = []
        chunk0_flushed = threading.Event()
        orig_client_cls = httpx.Client

        def route1_handler(request: httpx.Request) -> httpx.Response:
            u = str(request.url)
            if "g.api.mega.co.nz" in u:
                return httpx.Response(
                    200,
                    json=[{"s": total_len, "at": at_b64, "g": "https://gfs200.userstorage.mega.co.nz/dl/ticket_route1"}],
                )
            rng = request.headers.get("Range") or ""
            m = re.match(r"bytes=(\d+)-(\d*)", rng)
            assert m is not None
            start = int(m.group(1))
            end = int(m.group(2)) if m.group(2) else (total_len - 1)
            route1_ranges.append((start, end))
            if start == 0:
                body = ciphertext[0:cutoff_prefix]
                return httpx.Response(
                    206,
                    headers={
                        "Accept-Ranges": "bytes",
                        "Content-Range": f"bytes 0-{len(body) - 1}/{total_len}",
                        "Content-Length": str(len(body)),
                    },
                    content=body,
                )
            # Deterministically wait until worker 0 has flushed cutoff_prefix bytes before returning 509
            chunk0_flushed.wait(timeout=2.0)
            return httpx.Response(509, headers={"X-MEGA-Time-Left": "900"})

        def route2_handler(request: httpx.Request) -> httpx.Response:
            u = str(request.url)
            if "g.api.mega.co.nz" in u:
                return httpx.Response(
                    200,
                    json=[{"s": total_len, "at": at_b64, "g": "https://gfs202.userstorage.mega.co.nz/dl/ticket_route2"}],
                )
            # Simulate stale ticket_route1 returning 509 on route2 until refreshed via API
            if "ticket_route1" in u:
                return httpx.Response(509, headers={"X-MEGA-Time-Left": "900"})
            rng = request.headers.get("Range") or ""
            m = re.match(r"bytes=(\d+)-(\d*)", rng)
            assert m is not None
            start = int(m.group(1))
            end = int(m.group(2)) if m.group(2) else (total_len - 1)
            route2_ranges.append((start, end))
            body = ciphertext[start : end + 1]
            return httpx.Response(
                206,
                headers={
                    "Accept-Ranges": "bytes",
                    "Content-Range": f"bytes {start}-{end}/{total_len}",
                    "Content-Length": str(len(body)),
                },
                content=body,
            )

        active_handler = [route1_handler]

        def fake_client_factory(*args: Any, **kwargs: Any) -> httpx.Client:
            client_creations.append(
                {
                    "proxy": kwargs.pop("proxy", None),
                    "trust_env": kwargs.get("trust_env", True),
                    "limits": kwargs.get("limits"),
                }
            )
            kwargs["transport"] = httpx.MockTransport(active_handler[0])
            return orig_client_cls(*args, **kwargs)

        with tempfile.TemporaryDirectory() as tmp:
            part_path = Path(tmp) / "release_bundle.bin.aetherpart"
            with patch("httpx.Client", side_effect=fake_client_factory):
                # 0. Verify resolve_mega_file upgrades socks5:// -> socks5h:// and disables trust_env
                resolved_items = resolve_mega_file(mega_url, proxy_url="socks5://127.0.0.1:9051")
                self.assertEqual(len(resolved_items), 1)
                self.assertEqual(resolved_items[0].status, "ready")
                self.assertEqual(client_creations[-1]["proxy"], "socks5h://127.0.0.1:9051")
                self.assertFalse(client_creations[-1]["trust_env"])

                # 1. First transfer attempt over Proxy 1 hits mid-file HTTP 509
                client_creations.clear()
                progress_log_1: list[int] = []
                def _on_chunk_1(w: int, _t: int) -> None:
                    progress_log_1.append(w)
                    if w >= cutoff_prefix:
                        chunk0_flushed.set()

                with self.assertRaises(MegaQuotaExceeded) as ctx_509:
                    download_mega_file(
                        mega_url,
                        resolved_items[0].resolved_url,
                        part_path,
                        consume_rate=lambda _n, _s: None,
                        should_stop=lambda: False,
                        on_chunk=_on_chunk_1,
                        max_chunks=4,
                        expected_size=total_len,
                        expected_filename="release_bundle.bin",
                        proxy_url="socks5://127.0.0.1:9051",
                    )
                self.assertEqual(ctx_509.exception.wait_seconds, 900)
                self.assertTrue(all(c["proxy"] == "socks5h://127.0.0.1:9051" for c in client_creations))
                self.assertTrue(all(c["trust_env"] is False for c in client_creations))
                self.assertTrue(any(c["limits"] is not None for c in client_creations))

                # Prefix on disk MUST equal exact contiguous 333,333 decrypted bytes
                self.assertTrue(part_path.exists())
                self.assertEqual(part_path.stat().st_size, cutoff_prefix)
                self.assertEqual(part_path.read_bytes(), plaintext[:cutoff_prefix])
                self.assertEqual(progress_log_1[-1], cutoff_prefix)

                # 2. Rotate to Proxy 2 and resume (even passing stale resolved_url from Proxy 1!)
                active_handler[0] = route2_handler
                client_creations.clear()
                fname_out, size_out = download_mega_file(
                    mega_url,
                    resolved_items[0].resolved_url,
                    part_path,
                    consume_rate=lambda _n, _s: None,
                    should_stop=lambda: False,
                    on_chunk=lambda _w, _t: None,
                    max_chunks=4,
                    expected_size=total_len,
                    expected_filename="release_bundle.bin",
                    proxy_url="http://127.0.0.1:8082",
                )

                self.assertEqual(fname_out, "release_bundle.bin")
                self.assertEqual(size_out, total_len)
                self.assertTrue(all(c["proxy"] == "http://127.0.0.1:8082" for c in client_creations))
                self.assertTrue(all(c["trust_env"] is False for c in client_creations))
                # Zero bytes < cutoff_prefix were re-requested on Proxy 2!
                self.assertGreaterEqual(len(route2_ranges), 2)
                self.assertEqual(min(s for s, _e in route2_ranges), cutoff_prefix)
                self.assertEqual(part_path.stat().st_size, total_len)
                self.assertEqual(hashlib.sha256(part_path.read_bytes()).hexdigest(), expected_sha256)

    def test_mega_single_stream_mid_509_flush_adaptive_chunks_and_secret_redaction(self) -> None:
        """Single-stream MEGA flushes buffered ciphertext on mid-stream 509, resumes byte-exact on Route 2,
        scales chunk sizes adaptively, and redacts proxy credentials on errors."""
        # 1. Adaptive chunk sizing: 64 KiB when throttled, 256 KiB -> 512 KiB -> 1 MiB when unlimited
        throttled_limiter = TokenBucketLimiter(512)
        unlimited_limiter = TokenBucketLimiter(0)
        self.assertEqual(
            mega_mod._select_mega_chunk_size(16 * 1024 * 1024, consume_rate=throttled_limiter.consume),
            MEGA_STREAM_CHUNK_THROTTLED,
        )
        self.assertEqual(
            mega_mod._select_mega_chunk_size(500_000, consume_rate=unlimited_limiter.consume),
            MEGA_STREAM_CHUNK_BASE,
        )
        self.assertEqual(
            mega_mod._select_mega_chunk_size(4 * 1024 * 1024, consume_rate=unlimited_limiter.consume),
            MEGA_STREAM_CHUNK_MID,
        )
        self.assertEqual(
            mega_mod._select_mega_chunk_size(12 * 1024 * 1024, consume_rate=unlimited_limiter.consume),
            MEGA_STREAM_CHUNK_MAX,
        )

        # 2. Single-stream mid-stream 509 flush + exact resume on second route
        _raw_key, aes_key, nonce, key_b64, at_b64 = _build_mega_key_and_attr("single.iso")
        plaintext = os.urandom(400_000 + 7)
        enc_ctr, _ = make_ctr_decryptor(aes_key, nonce, offset=0)
        ciphertext = enc_ctr.update(plaintext) + enc_ctr.finalize()
        expected_sha = hashlib.sha256(plaintext).hexdigest()
        split_at = 123_457  # 123457 % 16 == 1

        class _Mid509Stream(httpx.SyncByteStream):
            def __iter__(self):
                yield ciphertext[:50_000]
                yield ciphertext[50_000:split_at]
                raise MegaQuotaExceeded(600)

        seen_route2_range: list[str] = []
        orig_client_cls = httpx.Client
        phase = [1]

        def handler(request: httpx.Request) -> httpx.Response:
            u = str(request.url)
            if "g.api.mega.co.nz" in u:
                return httpx.Response(
                    200,
                    json=[{"s": len(plaintext), "at": at_b64, "g": f"https://gfs.userstorage.mega.co.nz/dl/p{phase[0]}"}],
                )
            if phase[0] == 1:
                return httpx.Response(200, headers={"Content-Length": str(len(plaintext))}, stream=_Mid509Stream())
            rng = request.headers.get("Range") or ""
            seen_route2_range.append(rng)
            start = int(rng.split("=", 1)[1].split("-", 1)[0])
            return httpx.Response(
                206,
                headers={"Content-Range": f"bytes {start}-{len(plaintext) - 1}/{len(plaintext)}"},
                content=ciphertext[start:],
            )

        def make_cli(*a: Any, **kw: Any) -> httpx.Client:
            kw.pop("proxy", None)
            kw["transport"] = httpx.MockTransport(handler)
            return orig_client_cls(*a, **kw)

        mega_url = f"https://mega.nz/file/Single77#{key_b64}"
        with tempfile.TemporaryDirectory() as tmp:
            part_path = Path(tmp) / "single.iso.aetherpart"
            with patch("httpx.Client", side_effect=make_cli):
                with self.assertRaises(MegaQuotaExceeded):
                    download_mega_file(
                        mega_url,
                        "",
                        part_path,
                        consume_rate=unlimited_limiter.consume,
                        should_stop=lambda: False,
                        on_chunk=lambda _w, _t: None,
                        max_chunks=1,
                        proxy_url="socks5://127.0.0.1:1080",
                    )
                self.assertEqual(part_path.stat().st_size, split_at)
                self.assertEqual(part_path.read_bytes(), plaintext[:split_at])

                phase[0] = 2
                download_mega_file(
                    mega_url,
                    "",
                    part_path,
                    consume_rate=unlimited_limiter.consume,
                    should_stop=lambda: False,
                    on_chunk=lambda _w, _t: None,
                    max_chunks=1,
                    proxy_url="http://127.0.0.1:8080",
                )
            self.assertEqual(seen_route2_range, [f"bytes={split_at}-"])
            self.assertEqual(hashlib.sha256(part_path.read_bytes()).hexdigest(), expected_sha)

        # 3. resolve_mega_folder redacts proxy credentials from connection exceptions
        def fail_cli(*_a: Any, **kw: Any) -> httpx.Client:
            raise httpx.ProxyError(f"Failed proxy connect to {kw.get('proxy')}")

        with patch("httpx.Client", side_effect=fail_cli):
            folder_key_b64 = mega_b64encode(b"\x01" * 16)
            err_items = resolve_mega_folder(
                f"https://mega.nz/folder/Fld1#{folder_key_b64}",
                proxy_url="socks5://alice:topSecretPass99@127.0.0.1:1080",
            )
            self.assertEqual(err_items[0].status, "error")
            self.assertNotIn("topSecretPass99", err_items[0].error)
            self.assertIn("[REDACTED]", err_items[0].error)

    def test_host_resolvers_cooldown_parsing_and_proxy_forwarding(self) -> None:
        """resolve_file_host(..., proxy_url=..., raise_on_cooldown=True) parses 1Fichier/XFS wait timers
        into HostCooldownDetected, preserves LinkGrabber compatibility by default, and threads proxy_url."""
        # 1. Unit checks for parse_host_cooldown_seconds
        self.assertEqual(parse_host_cooldown_seconds("You must wait 45 minutes", "1fichier"), 2700)
        self.assertEqual(
            parse_host_cooldown_seconds("<div class='err'>Wait <b>1</b> hour <span>12</span> minutes</div>", "sendcm"),
            4320,
        )
        self.assertEqual(
            parse_host_cooldown_seconds(
                "<p>You have to wait 2 hours, 5 minutes and 30 seconds until the next download</p>",
                "datanodes",
            ),
            7530,
        )
        # Tiny 5-second JS button countdown without cooldown wording must NOT false-positive
        self.assertIsNone(parse_host_cooldown_seconds("<span>Please wait 5 seconds</span>", "sendcm"))

        # 2. 1Fichier cooldown + Send.cm POST cooldown + MediaFire/GoFile proxy forwarding
        seen_proxies: list[tuple[str | None, bool]] = []
        seen_probe_proxies: list[str | None] = []
        orig_client_cls = httpx.Client

        def resolver_handler(request: httpx.Request) -> httpx.Response:
            u = str(request.url)
            if "1fichier.com" in u:
                return httpx.Response(
                    200,
                    headers={"content-type": "text/html; charset=utf-8"},
                    text="<html><body><div class='ct_warn'>Warning ! Without subscription, you must wait 45 minutes between downloads.</div></body></html>",
                )
            if "send.cm" in u:
                if request.method == "GET":
                    return httpx.Response(
                        200,
                        headers={"content-type": "text/html; charset=utf-8"},
                        text="<html><body><form name='F1' action='https://send.cm/abcdef12'><input name='op' value='download2'/></form></body></html>",
                    )
                return httpx.Response(
                    200,
                    headers={"content-type": "text/html; charset=utf-8"},
                    text="<html><body><div class='alert alert-danger'>Wait 1 hour 12 minutes</div></body></html>",
                )
            if "datanodes.to" in u:
                return httpx.Response(
                    200,
                    headers={"content-type": "text/html; charset=utf-8"},
                    text="<html><body><div class='err'>You have to wait 18 minutes, 15 seconds until the next download</div></body></html>",
                )
            if "mediafire.com" in u:
                return httpx.Response(
                    200,
                    headers={"content-type": "text/html; charset=utf-8"},
                    text='<html><body><a id="downloadButton" href="https://download10.mediafire.com/tok/archive.7z">DL</a></body></html>',
                )
            return httpx.Response(404)

        def make_cli(*a: Any, **kw: Any) -> httpx.Client:
            seen_proxies.append((kw.pop("proxy", None), kw.get("trust_env", True)))
            kw["transport"] = httpx.MockTransport(resolver_handler)
            return orig_client_cls(*a, **kw)

        def fake_probe(url: str, *, proxy_url: str | None = None, **_kw: Any) -> dict[str, Any]:
            seen_probe_proxies.append(proxy_url)
            return {
                "status_code": 200,
                "is_html": False,
                "resolved_url": url,
                "filename": "archive.7z",
                "content_length": 65536,
                "supports_range": True,
                "content_type": "application/x-7z-compressed",
            }

        with (
            patch("aether_dl.host_resolvers.httpx.Client", side_effect=make_cli),
            patch("aether_dl.host_resolvers.probe_http", side_effect=fake_probe),
        ):
            # 1Fichier with raise_on_cooldown=True raises HostCooldownDetected
            with self.assertRaises(HostCooldownDetected) as cd_1f:
                resolve_file_host(
                    "https://1fichier.com/?xyz987654",
                    proxy_url="socks5://127.0.0.1:9050",
                    raise_on_cooldown=True,
                )
            self.assertEqual(cd_1f.exception.host_key, "1fichier")
            self.assertEqual(cd_1f.exception.wait_seconds, 2700)
            self.assertTrue(cd_1f.exception.exact)
            self.assertEqual(seen_proxies[-1], ("socks5h://127.0.0.1:9050", False))

            # 1Fichier with default raise_on_cooldown=False returns error GrabbedItem (100% LinkGrabber compatible!)
            items_1f_compat = resolve_file_host(
                "https://1fichier.com/?xyz987654",
                proxy_url="socks5://127.0.0.1:9050",
            )
            self.assertIsNotNone(items_1f_compat)
            assert items_1f_compat is not None
            self.assertEqual(items_1f_compat[0].status, "error")
            self.assertTrue(items_1f_compat[0].can_open_browser)

            # Send.cm form POST wait timer -> HostCooldownDetected(4320s)
            with self.assertRaises(HostCooldownDetected) as cd_send:
                resolve_file_host(
                    "https://send.cm/abcdef12",
                    proxy_url="http://127.0.0.1:8118",
                    raise_on_cooldown=True,
                )
            self.assertEqual(cd_send.exception.host_key, "sendcm")
            self.assertEqual(cd_send.exception.wait_seconds, 4320)
            self.assertEqual(seen_proxies[-1], ("http://127.0.0.1:8118", False))

            # DataNodes GET wait timer -> HostCooldownDetected(1095s)
            with self.assertRaises(HostCooldownDetected) as cd_dn:
                resolve_file_host(
                    "https://datanodes.to/qwerty99",
                    proxy_url="http://127.0.0.1:8118",
                    raise_on_cooldown=True,
                )
            self.assertEqual(cd_dn.exception.host_key, "datanodes")
            self.assertEqual(cd_dn.exception.wait_seconds, 18 * 60 + 15)

            # MediaFire threads proxy_url to BOTH httpx.Client AND probe_http
            seen_proxies.clear()
            seen_probe_proxies.clear()
            mf_items = resolve_file_host(
                "https://www.mediafire.com/file/abc123/archive.7z/file",
                proxy_url="socks5://127.0.0.1:1080",
            )
            assert mf_items is not None
            self.assertEqual(mf_items[0].status, "ready")
            self.assertEqual(seen_proxies[-1], ("socks5h://127.0.0.1:1080", False))
            self.assertEqual(seen_probe_proxies[-1], "socks5h://127.0.0.1:1080")

            # Optional Debrid fallback unrestricts cleanly even when raise_on_cooldown=True
            deb_ready = GrabbedItem(
                url="https://1fichier.com/?xyz987654",
                resolved_url="https://rdeb.io/d/fast.zip",
                filename="fast.zip",
                package_name="Debrid (Real-Debrid)",
                status="ready",
            )
            with patch("aether_dl.host_resolvers.unrestrict_link", return_value=deb_ready) as mock_deb:
                deb_res = resolve_file_host(
                    "https://1fichier.com/?xyz987654",
                    debrid_provider="realdebrid",
                    debrid_api_key="RD_TOKEN",
                    proxy_url="socks5://127.0.0.1:9050",
                    raise_on_cooldown=True,
                )
                mock_deb.assert_called_once()
                assert deb_res is not None
                self.assertEqual(deb_res[0].resolved_url, "https://rdeb.io/d/fast.zip")

    def test_analyze_url_passes_proxy_to_ytdlp_and_deep_scan_webpage(self) -> None:
        """analyze_url(..., proxy_url=...) passes normalized proxy to yt-dlp options and deep_scan_webpage."""
        captured_ydl_opts: list[dict[str, Any]] = []

        class _FakeYDL:
            def __init__(self, opts: dict[str, Any]) -> None:
                captured_ydl_opts.append(dict(opts))

            def __enter__(self) -> "_FakeYDL":
                return self

            def __exit__(self, *_a: object) -> None:
                return None

            def extract_info(self, url: str, download: bool = False) -> dict[str, Any]:
                return {
                    "id": "dQw4w9WgXcQ",
                    "title": "Test Video",
                    "ext": "mp4",
                    "duration": 120,
                    "uploader": "DemoChannel",
                    "webpage_url": url,
                    "formats": [
                        {"format_id": "137", "ext": "mp4", "height": 1080, "fps": 30, "vcodec": "avc1", "acodec": "mp4a", "filesize": 10_000_000}
                    ],
                }

        with (
            patch.object(la_mod.yt_dlp, "YoutubeDL", _FakeYDL),
            patch("aether_dl.link_analyzer.ydl_cookie_opts", return_value={}),
        ):
            items = la_mod.analyze_url(
                "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
                proxy_url="socks5://127.0.0.1:9050",
            )
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0].engine, "ytdlp")
            self.assertEqual(items[0].status, "ready")
            self.assertEqual(len(captured_ydl_opts), 1)
            self.assertEqual(captured_ydl_opts[0].get("proxy"), "socks5h://127.0.0.1:9050")

            # Loopback media target must NOT set ydl_opts["proxy"]
            captured_ydl_opts.clear()
            la_mod._extract_ytdlp_info("http://127.0.0.1:8080/live.m3u8", {}, proxy_url="http://127.0.0.1:8888")
            self.assertNotIn("proxy", captured_ydl_opts[0])

        # Verify deep_scan_webpage forwards proxy_url & trust_env=False
        seen_scan_cli: list[tuple[str | None, bool]] = []
        orig_client_cls = httpx.Client

        def scan_handler(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"content-type": "text/html; charset=utf-8"},
                text='<html><head><title>Mirrors</title></head><body><a href="https://cdn.example.org/build.AppImage">AppImage</a></body></html>',
            )

        def make_scan_cli(*a: Any, **kw: Any) -> httpx.Client:
            seen_scan_cli.append((kw.pop("proxy", None), kw.get("trust_env", True)))
            kw["transport"] = httpx.MockTransport(scan_handler)
            return orig_client_cls(*a, **kw)

        with patch("aether_dl.link_analyzer.httpx.Client", side_effect=make_scan_cli):
            scraped = la_mod.deep_scan_webpage(
                "https://releases.example.org/downloads.html",
                proxy_url="http://127.0.0.1:8888",
            )
        self.assertEqual(len(scraped), 1)
        self.assertEqual(scraped[0].filename, "build.AppImage")
        self.assertEqual(seen_scan_cli[-1], ("http://127.0.0.1:8888", False))

    def test_torrent_loopback_rpc_enforces_trust_env_false_and_libtorrent_high_throughput_tuning(self) -> None:
        """All BitTorrent loopback RPC clients enforce trust_env=False (immune to HTTP_PROXY/ALL_PROXY),
        and LibtorrentSessionManager applies guarded high-throughput settings cleanly."""

        class _LoopbackRpcHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                body = b"[]"
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:  # noqa: N802
                if self.path == "/jsonrpc":
                    body = json.dumps({"jsonrpc": "2.0", "id": "aether", "result": {"version": "1.37.0"}}).encode()
                elif self.path == "/transmission/rpc":
                    body = json.dumps({"result": "success", "arguments": {"version": "4.0.6"}}).encode()
                else:
                    body = b"Ok."
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        # Poison proxy env vars to port 1 (connection refused if trust_env=True!)
        poison_env = {
            "HTTP_PROXY": "http://127.0.0.1:1",
            "HTTPS_PROXY": "http://127.0.0.1:1",
            "ALL_PROXY": "socks5://127.0.0.1:1",
            "http_proxy": "http://127.0.0.1:1",
            "all_proxy": "socks5://127.0.0.1:1",
            "NO_PROXY": "",
            "no_proxy": "",
        }
        with local_http_server(_LoopbackRpcHandler) as (_srv, _port, base_url):
            with patch.dict(os.environ, poison_env, clear=False):
                aria = Aria2RpcManager()
                aria._rpc_url = f"{base_url}/jsonrpc"
                tr = TransmissionRpcManager()
                tr._rpc_url = f"{base_url}/transmission/rpc"
                qb = QBittorrentRpcManager()
                qb._base_url = base_url
                try:
                    self.assertEqual(aria._call("aria2.getVersion"), {"version": "1.37.0"})
                    self.assertFalse(aria._http_client.trust_env)  # type: ignore[union-attr]

                    self.assertEqual(tr._rpc_call("session-get"), {"version": "4.0.6"})
                    self.assertFalse(tr._http_client.trust_env)  # type: ignore[union-attr]

                    st_qb = qb.tell_status("a" * 40)
                    self.assertEqual(st_qb["status"], "removed")
                    self.assertFalse(qb._http_client.trust_env)  # type: ignore[union-attr]
                finally:
                    aria.shutdown()
                    tr.shutdown()
                    qb.shutdown()

                # Also verify post-shutdown ephemeral _rpc_client enforces trust_env=False
                with aria._rpc_client(timeout=2.0) as eph_cli:
                    self.assertFalse(eph_cli.trust_env)

        # Verify LibtorrentSessionManager high-throughput settings & safe key filtering
        fake_lt = types.ModuleType("libtorrent")
        applied_dicts: list[dict[str, Any]] = []

        class _FakeSession:
            def __init__(self, initial: dict[str, Any] | None = None) -> None:
                if initial is not None:
                    applied_dicts.append(dict(initial))

            def apply_settings(self, patch_d: dict[str, Any]) -> None:
                if "unsupported_future_key" in patch_d and len(patch_d) > 1:
                    raise KeyError("unsupported_future_key")
                applied_dicts.append(dict(patch_d))

        # Simulate libtorrent 2.x default_settings() omitting legacy lt 1.2 `cache_size`
        lt2_supported_keys = {
            "listen_interfaces",
            "enable_dht",
            "enable_lsd",
            "enable_upnp",
            "enable_natpmp",
            "announce_to_all_tiers",
            "announce_to_all_trackers",
            "active_downloads",
            "active_seeds",
            "active_limit",
            "dht_bootstrap_nodes",
            "download_rate_limit",
            "upload_rate_limit",
            "connections_limit",
            "max_queued_disk_bytes",
            "connection_speed",
            "max_out_request_queue",
            "max_allowed_in_request_queue",
            "aio_threads",
            "hashing_threads",
            "send_buffer_watermark",
            "send_buffer_low_watermark",
            "send_buffer_watermark_factor",
            "unchoke_slots_limit",
            "mixed_mode_algorithm",
            "file_pool_size",
            "checking_mem_usage",
            "peer_connect_timeout",
            "request_timeout",
            "rate_limit_ip_overhead",
            "alert_mask",
            "prefer_rc4",
        }
        fake_lt.default_settings = lambda: {k: 0 for k in lt2_supported_keys}  # type: ignore[attr-defined]
        fake_lt.session = _FakeSession  # type: ignore[attr-defined]

        with (
            patch.dict(sys.modules, {"libtorrent": fake_lt}),
            patch("aether_dl.torrent_engine._lt_dht_state_path", return_value=Path("/nonexistent/lt_dht.dat")),
        ):
            lt_mgr = LibtorrentSessionManager()
            try:
                lt_mgr.ensure_running(dl_limit_kbps=0, ul_limit_kbps=0, max_peers=120)
                self.assertGreaterEqual(len(applied_dicts), 1)
                cfg = applied_dicts[0]
                self.assertNotIn("cache_size", cfg)
                self.assertGreaterEqual(cfg["aio_threads"], 8)
                self.assertLessEqual(cfg["aio_threads"], 16)
                self.assertEqual(cfg["checking_mem_usage"], 1024)
                self.assertEqual(cfg["max_out_request_queue"], 2000)
                self.assertEqual(cfg["max_allowed_in_request_queue"], 2500)
                self.assertEqual(cfg["send_buffer_watermark"], 10 * 1024 * 1024)
                self.assertEqual(cfg["send_buffer_low_watermark"], 2 * 1024 * 1024)
                self.assertEqual(cfg["send_buffer_watermark_factor"], 150)
                self.assertEqual(cfg["mixed_mode_algorithm"], 0)

                # Per-key fallback when apply_settings rejects one key in a batch
                applied_dicts.clear()
                te_mod.LibtorrentSessionManager._safe_apply_lt_settings(
                    lt_mgr._ses,
                    None,
                    {"aio_threads": 8, "unsupported_future_key": 999},
                )
                self.assertIn({"aio_threads": 8}, applied_dicts)
            finally:
                lt_mgr.shutdown()

    def test_verifier_pass2_magnet_proxy_mega_403_parallel_resume_secret_variants_and_gofile_cache_cap(self) -> None:
        """Verify:
        1) analyze_url('magnet:?...', proxy_url=...) & unwrapped magnet & deep_scan_webpage forward proxy_url to analyze_torrent_source.
        2) Stale pre-resolved MEGA dl_url returning HTTP 403 on proxy rotation refreshes dl_url and keeps 4-socket parallel transfer.
        3) Percent-encoded & '@'-containing proxy passwords never leak in _redact_proxy_error or escaping _mega_api_call/stream_mega_file errors.
        4) _GOFILE_PROXY_TOKEN_CACHE prunes expired tokens and caps size <= _GOFILE_PROXY_CACHE_MAX across rotating session proxies.
        """
        # 1. Magnet proxy_url forwarding in analyze_url (direct & unwrapped) and deep_scan_webpage
        seen_magnet_proxies: list[str | None] = []

        def fake_analyze_torrent(src: str, raw_bytes: bytes | None = None, *, proxy_url: str | None = None) -> list[GrabbedItem]:
            seen_magnet_proxies.append(proxy_url)
            return [GrabbedItem(url=src, resolved_url=src, filename="iso.torrent", engine="torrent", status="ready")]

        mag_uri = "magnet:?xt=urn:btih:" + "b" * 40 + "&dn=LinuxISO"
        with patch.object(la_mod, "analyze_torrent_source", side_effect=fake_analyze_torrent):
            res_direct_mag = la_mod.analyze_url(mag_uri, proxy_url="socks5://127.0.0.1:9050")
            self.assertEqual(res_direct_mag[0].engine, "torrent")
            self.assertEqual(seen_magnet_proxies[-1], "socks5://127.0.0.1:9050")

            # Unwrapped shortener -> magnet:? also forwards proxy_url
            with patch.object(la_mod, "unwrap_redirect_chain", return_value=(mag_uri, False)):
                res_unwrapped_mag = la_mod.analyze_url("https://bit.ly/mag123", proxy_url="http://127.0.0.1:8118")
                self.assertEqual(res_unwrapped_mag[0].engine, "torrent")
                self.assertEqual(seen_magnet_proxies[-1], "http://127.0.0.1:8118")

        # 2. Stale pre-resolved MEGA dl_url returning HTTP 403 on rotated proxy refreshes & stays 4-socket parallel
        _raw_key, aes_key, nonce, key_b64, at_b64 = _build_mega_key_and_attr("parallel403.bin")
        total_len = (2 * 1024 * 1024) + 50_000
        plaintext = os.urandom(total_len)
        enc_ctr, _ = make_ctr_decryptor(aes_key, nonce, offset=0)
        ciphertext = enc_ctr.update(plaintext) + enc_ctr.finalize()
        fresh_ranges: list[tuple[int, int]] = []
        orig_client_cls = httpx.Client

        def mega_403_handler(request: httpx.Request) -> httpx.Response:
            u = str(request.url)
            if "g.api.mega.co.nz" in u:
                return httpx.Response(
                    200,
                    json=[{"s": total_len, "at": at_b64, "g": "https://gfs301.userstorage.mega.co.nz/dl/fresh_ticket"}],
                )
            if "stale_ip_bound_ticket" in u:
                return httpx.Response(403)
            m = re.match(r"bytes=(\d+)-(\d*)", request.headers.get("Range") or "")
            assert m is not None
            s = int(m.group(1))
            e = int(m.group(2)) if m.group(2) else (total_len - 1)
            fresh_ranges.append((s, e))
            body = ciphertext[s : e + 1]
            return httpx.Response(
                206,
                headers={"Accept-Ranges": "bytes", "Content-Range": f"bytes {s}-{e}/{total_len}", "Content-Length": str(len(body))},
                content=body,
            )

        def make_403_cli(*a: Any, **kw: Any) -> httpx.Client:
            kw.pop("proxy", None)
            kw["transport"] = httpx.MockTransport(mega_403_handler)
            return orig_client_cls(*a, **kw)

        with tempfile.TemporaryDirectory() as tmp:
            part_path = Path(tmp) / "parallel403.bin.aetherpart"
            with patch("httpx.Client", side_effect=make_403_cli):
                download_mega_file(
                    f"https://mega.nz/file/Par403#{key_b64}",
                    "https://gfs300.userstorage.mega.co.nz/dl/stale_ip_bound_ticket",
                    part_path,
                    consume_rate=lambda _n, _s: None,
                    should_stop=lambda: False,
                    on_chunk=lambda _w, _t: None,
                    max_chunks=4,
                    expected_size=total_len,
                    expected_filename="parallel403.bin",
                    proxy_url="http://127.0.0.1:8082",
                )
            # Confirm refreshed ticket ran across all 4 parallel chunks (NOT 1 single-stream Range!)
            self.assertEqual(len(fresh_ranges), 4)
            self.assertEqual(hashlib.sha256(part_path.read_bytes()).hexdigest(), hashlib.sha256(plaintext).hexdigest())

        # 3. Percent-encoded & '@'-containing proxy passwords redacted across all 3 modules + escaping MEGA calls
        encoded_proxy = "http://user:HttpP%40ss%2142@127.0.0.1:8080"
        at_proxy = "http://user:My@Pass#99@127.0.0.1:8080"
        sample_leak = "Connect error via http://user:My@Pass#99@127.0.0.1:8080/x (decoded=HttpP@ss!42 raw=HttpP%40ss%2142)"
        for mod in (mega_mod, hr_mod, la_mod):
            r1 = mod._redact_proxy_error(sample_leak, encoded_proxy)
            self.assertNotIn("HttpP@ss!42", r1)
            self.assertNotIn("HttpP%40ss%2142", r1)
            self.assertNotIn("My@Pass#99", r1)

        def fail_proxy_client(*_a: Any, **_kw: Any) -> httpx.Client:
            raise httpx.ProxyError("Proxy auth failed for decoded secret HttpP@ss!42 on http://user:My@Pass#99@127.0.0.1:8080")

        with patch("httpx.Client", side_effect=fail_proxy_client):
            with self.assertRaises(httpx.ProxyError) as api_err:
                mega_mod._mega_api_call([{"a": "g"}], proxy_url=encoded_proxy)
            self.assertNotIn("HttpP@ss!42", str(api_err.exception))
            self.assertNotIn("My@Pass#99", str(api_err.exception))
            self.assertNotIn("Pass#99", str(api_err.exception))
            self.assertIsNone(api_err.exception.__cause__)

        # 4. _GOFILE_PROXY_TOKEN_CACHE prunes expired tokens and stays <= _GOFILE_PROXY_CACHE_MAX
        fake_acc_resp = MagicMock(status_code=200)
        fake_acc_resp.json.return_value = {"status": "ok", "data": {"token": "guest_tok"}}
        fake_gofile_cli = MagicMock()
        fake_gofile_cli.post.return_value = fake_acc_resp
        with hr_mod._GOFILE_TOKEN_LOCK:
            hr_mod._GOFILE_PROXY_TOKEN_CACHE.clear()
            hr_mod._GOFILE_PROXY_TOKEN_CACHE["http://expired:1"] = (0.0, "old_tok")
        for idx in range(hr_mod._GOFILE_PROXY_CACHE_MAX + 20):
            tok, err = hr_mod._get_gofile_token(
                fake_gofile_cli,
                force_refresh=True,
                proxy_url=f"socks5h://u:s{idx}@127.0.0.1:9050",
            )
            self.assertEqual(tok, "guest_tok")
            self.assertEqual(err, "")
        with hr_mod._GOFILE_TOKEN_LOCK:
            self.assertNotIn("http://expired:1", hr_mod._GOFILE_PROXY_TOKEN_CACHE)
            self.assertLessEqual(len(hr_mod._GOFILE_PROXY_TOKEN_CACHE), hr_mod._GOFILE_PROXY_CACHE_MAX)
            hr_mod._GOFILE_PROXY_TOKEN_CACHE.clear()


if __name__ == "__main__":
    unittest.main()
