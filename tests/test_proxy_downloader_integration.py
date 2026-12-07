# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""End-to-end integration tests for DownloadManager proxy routing, mid-transfer failover, and safe reconnect."""

from __future__ import annotations

import hashlib
import http.server
import json
import os
import struct
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from aether_dl.database import Database
from aether_dl.downloader import (
    HTTP_SLICE_BASE,
    HTTP_SLICE_MAX,
    HTTP_SLICE_MID,
    HTTP_SLICE_THROTTLED,
    DownloadManager,
)
from aether_dl.host_resolvers import HostCooldownDetected
from aether_dl.mega_engine import mega_b64encode
from aether_dl.models import AppSettings, DownloadItem, GrabbedItem
from tests.test_proxy_core import (
    _LoopbackHttpProxyServer,
    _LoopbackSocks5Server,
    _ThreadedHTTPServer,
)


def _build_encrypted_mega_fixture(plaintext: bytes, filename: str) -> tuple[str, str, bytes]:
    """Build a valid MEGA URL, encrypted 'at' attribute string, and AES-128-CTR ciphertext."""
    aes_key = bytes(range(1, 17))
    nonce = bytes(range(17, 25))
    meta_mac = b"\x11\x22\x33\x44\x55\x66\x77\x88"

    iv = nonce + b"\x00" * 8
    enc_ctr = Cipher(algorithms.AES(aes_key), modes.CTR(iv)).encryptor()
    ciphertext = enc_ctr.update(plaintext) + enc_ctr.finalize()

    attr_raw = ("MEGA" + json.dumps({"n": filename})).encode("utf-8")
    pad_len = (-len(attr_raw)) % 16
    attr_padded = attr_raw + (b"\x00" * pad_len)
    enc_cbc = Cipher(algorithms.AES(aes_key), modes.CBC(b"\x00" * 16)).encryptor()
    attr_b64 = mega_b64encode(enc_cbc.update(attr_padded) + enc_cbc.finalize())

    k_words = struct.unpack(">4I", aes_key)
    n_words = struct.unpack(">2I", nonce)
    m_words = struct.unpack(">2I", meta_mac)
    scrambled = struct.pack(
        ">8I",
        k_words[0] ^ n_words[0],
        k_words[1] ^ n_words[1],
        k_words[2] ^ m_words[0],
        k_words[3] ^ m_words[1],
        n_words[0],
        n_words[1],
        m_words[0],
        m_words[1],
    )
    key_b64 = mega_b64encode(scrambled)
    share_url = f"https://mega.nz/file/TestNode99#{key_b64}"
    return share_url, attr_b64, ciphertext


def _wait_for_status(
    mgr: DownloadManager,
    download_id: str,
    target_statuses: tuple[str, ...] = ("completed", "failed"),
    timeout: float = 15.0,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    last_snap: dict[str, Any] = {}
    while time.monotonic() < deadline:
        snap = mgr.get_snapshot()
        row = next((d for d in snap["downloads"] if d["id"] == download_id), None)
        if row is not None:
            last_snap = row
            if row["status"] in target_statuses:
                return row
        time.sleep(0.03)
    raise AssertionError(f"Download {download_id} did not reach {target_statuses}; last={last_snap}")


class ProxyDownloaderIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mega_plain = os.urandom(3 * 1024 * 1024 + 137)  # >3 MiB non-16B-aligned binary for parallel MEGA!
        cls.mega_sha = hashlib.sha256(cls.mega_plain).hexdigest()
        cls.mega_url, cls.mega_at, cls.mega_cipher = _build_encrypted_mega_fixture(
            cls.mega_plain, "mega_failover.bin"
        )

        cls.http_blob = os.urandom(512 * 1024)
        cls.http_sha = hashlib.sha256(cls.http_blob).hexdigest()
        cls.bigger_blob = os.urandom(600_000)
        cls.bigger_sha = hashlib.sha256(cls.bigger_blob).hexdigest()

        cls.state_lock = threading.Lock()
        cls.mega_socks2_baseline = 0
        cls.mega_cutoff_bytes = 900_000  # Force HTTP 509 mid-file on Proxy 1!
        cls.current_public_ip = "203.0.113.10"
        cls.ip_bound_reqs: list[str] = []
        cls.range_failover_reqs: list[tuple[str, str, str]] = []
        cls.reconnect_allowed_after_ip = "203.0.113.99"

        class _MultiRoleHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                clen = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(clen) if clen > 0 else b"[]"
                try:
                    reqs = json.loads(raw.decode("utf-8"))
                except Exception:
                    reqs = [{}]
                with cls.socks2.lock:
                    on_proxy2 = len(cls.socks2.events) > cls.mega_socks2_baseline
                ticket_tag = "t2" if on_proxy2 else "t1"
                ticket_host = f"http://gfs.mega.aether.test:{cls.origin_port}/mega_dl/{ticket_tag}"
                resp_body = json.dumps(
                    [{"s": len(cls.mega_cipher), "at": cls.mega_at, "g": ticket_host}] * max(1, len(reqs))
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp_body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(resp_body)

            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/ip" or self.path.startswith("/ip?"):
                    ip_state_file = getattr(cls, "ip_state_file", None)
                    if ip_state_file and Path(ip_state_file).is_file():
                        cur_ip = Path(ip_state_file).read_text(encoding="utf-8").strip()
                    else:
                        cur_ip = cls.current_public_ip
                    body = json.dumps({"ip": cur_ip}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                    return

                # 1. MEGA storage endpoint: Ticket t1 cuts off mid-stream and returns 509 on retry; t2+ serve full ranges!
                if self.path.startswith("/mega_dl/"):
                    parts = self.path.strip("/").split("/")
                    ticket_id = parts[1] if len(parts) >= 2 else "t1"
                    start = 0
                    end = len(cls.mega_cipher) - 1
                    if len(parts) >= 3 and "-" in parts[2]:
                        s_raw, e_raw = parts[2].split("-", 1)
                        start = int(s_raw) if s_raw else 0
                        end = int(e_raw) if e_raw else (len(cls.mega_cipher) - 1)
                    rng = self.headers.get("Range") or ""
                    if rng.startswith("bytes="):
                        s_raw, e_raw = rng[6:].split("-", 1)
                        start = int(s_raw) if s_raw else 0
                        end = int(e_raw) if e_raw else (len(cls.mega_cipher) - 1)
                    end = min(end, len(cls.mega_cipher) - 1)

                    if ticket_id == "t1":
                        if start >= cls.mega_cutoff_bytes:
                            self.send_response(509)
                            self.send_header("X-Mega-Time-Left", "1800")
                            self.send_header("Content-Length", "0")
                            self.send_header("Connection", "close")
                            self.end_headers()
                            return
                        # Stream up to cutoff on t1 then close connection so next Range request hits 509!
                        eff_end = min(end, cls.mega_cutoff_bytes - 1)
                        slice_b = cls.mega_cipher[start : eff_end + 1]
                        declared_len = (end - start) + 1
                        self.send_response(200 if not rng else 206)
                        self.send_header("Content-Type", "application/octet-stream")
                        if rng:
                            self.send_header("Content-Range", f"bytes {start}-{end}/{len(cls.mega_cipher)}")
                        self.send_header("Content-Length", str(declared_len))
                        self.send_header("Connection", "close")
                        self.end_headers()
                        self.wfile.write(slice_b)
                        self.wfile.flush()
                        return

                    slice_ok = cls.mega_cipher[start : end + 1]
                    self.send_response(206 if (rng or len(parts) >= 3) else 200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Content-Range", f"bytes {start}-{end}/{len(cls.mega_cipher)}")
                    self.send_header("Content-Length", str(len(slice_ok)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(slice_ok)
                    return

                # 2. Steady stream endpoint (used for concurrent Direct download & non-resumable stream test)
                if self.path == "/steady_no_range.bin":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Accept-Ranges", "none")
                    self.send_header("Content-Length", str(len(cls.http_blob)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    pos = 0
                    step = 65536
                    release_ev = getattr(cls, "steady_release_ev", None)
                    mid_hold_done = False
                    hold_threshold = min(393216, max(step, len(cls.http_blob) // 2))
                    while pos < len(cls.http_blob):
                        self.wfile.write(cls.http_blob[pos : pos + step])
                        self.wfile.flush()
                        pos += step
                        if release_ev is not None and not mid_hold_done and pos >= hold_threshold:
                            mid_hold_done = True
                            release_ev.wait(timeout=10.0)
                        else:
                            time.sleep(0.045)
                    return

                # 3. IP-bound token download endpoint
                if self.path.startswith("/dl_token/"):
                    tok = self.path.rsplit("/", 1)[-1]
                    with cls.state_lock:
                        cls.ip_bound_reqs.append(tok)
                    if tok == "direct_blocked":
                        self.send_response(429)
                        self.send_header("Retry-After", "900")
                        self.send_header("Content-Length", "0")
                        self.send_header("Connection", "close")
                        self.end_headers()
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(cls.http_blob)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(cls.http_blob)
                    return

                # 4. Reconnect-gated direct endpoint: returns 429 until ip_state_file flips to 203.0.113.99
                if self.path == "/reconnect_gated.bin":
                    ip_state_file = getattr(cls, "ip_state_file", None)
                    cur_ip = (
                        Path(ip_state_file).read_text(encoding="utf-8").strip()
                        if (ip_state_file and Path(ip_state_file).is_file())
                        else cls.current_public_ip
                    )
                    if cur_ip != cls.reconnect_allowed_after_ip:
                        self.send_response(429)
                        self.send_header("Retry-After", "1200")
                        self.send_header("Content-Length", "0")
                        self.send_header("Connection", "close")
                        self.end_headers()
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(cls.http_blob)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(cls.http_blob)
                    return

                # 5. Mid-file Range failover endpoint for IP-bound hoster (Node 1 cuts at 300_000B -> 429; Node 2 serves 206)
                if self.path.startswith("/range_failover_dl/"):
                    ticket = self.path.rsplit("/", 1)[-1]
                    rng = self.headers.get("Range") or ""
                    if_rng = self.headers.get("If-Range") or ""
                    with cls.state_lock:
                        cls.range_failover_reqs.append((ticket, rng, if_rng))
                    cutoff = 300_000  # Non-slice-aligned mid-file cutoff!
                    start = 0
                    end = len(cls.http_blob) - 1
                    if rng.startswith("bytes="):
                        s_raw, e_raw = rng[6:].split("-", 1)
                        start = int(s_raw) if s_raw else 0
                        end = int(e_raw) if e_raw else (len(cls.http_blob) - 1)
                    end = min(end, len(cls.http_blob) - 1)

                    if ticket == "node1_cut":
                        if start >= cutoff:
                            self.send_response(429)
                            self.send_header("Retry-After", "900")
                            self.send_header("Content-Length", "0")
                            self.send_header("Connection", "close")
                            self.end_headers()
                            return
                        partial = cls.http_blob[start:cutoff]
                        declared_len = (end - start) + 1
                        self.send_response(206 if rng else 200)
                        self.send_header("Content-Type", "application/octet-stream")
                        self.send_header("Accept-Ranges", "bytes")
                        self.send_header("ETag", '"node1-etag-v1"')
                        if rng:
                            self.send_header("Content-Range", f"bytes {start}-{end}/{len(cls.http_blob)}")
                        self.send_header("Content-Length", str(declared_len))
                        self.send_header("Connection", "close")
                        self.end_headers()
                        self.wfile.write(partial)
                        self.wfile.flush()
                        return

                    # Node 2 uses a distinct mirror ETag; if stale If-Range from Node 1 leaked, RFC 7233 would return 200!
                    node2_etag = '"node2-mirror-etag-v2"'
                    if rng and (not if_rng or if_rng == node2_etag):
                        chunk_b = cls.http_blob[start : end + 1]
                        self.send_response(206)
                        self.send_header("Content-Type", "application/octet-stream")
                        self.send_header("Accept-Ranges", "bytes")
                        self.send_header("ETag", node2_etag)
                        self.send_header("Content-Range", f"bytes {start}-{end}/{len(cls.http_blob)}")
                        self.send_header("Content-Length", str(len(chunk_b)))
                        self.send_header("Connection", "close")
                        self.end_headers()
                        self.wfile.write(chunk_b)
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("ETag", node2_etag)
                    self.send_header("Content-Length", str(len(cls.http_blob)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(cls.http_blob)
                    return

                # 6. Expired Debrid CDN link returning 410 Gone to trigger _refresh_expired_host_url
                if self.path == "/expired_debrid_410":
                    self.send_response(410)
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    return

                # 7. Modified mirror file with larger size (600_000 bytes != 524_288 bytes) for cross-node size guard
                if self.path == "/bigger_mirror.bin":
                    rng_b = self.headers.get("Range") or ""
                    if rng_b.startswith("bytes="):
                        s_raw, e_raw = rng_b[6:].split("-", 1)
                        sb = int(s_raw) if s_raw else 0
                        eb = min(int(e_raw) if e_raw else (len(cls.bigger_blob) - 1), len(cls.bigger_blob) - 1)
                        part_b = cls.bigger_blob[sb : eb + 1]
                        self.send_response(206)
                        self.send_header("Content-Type", "application/octet-stream")
                        self.send_header("Accept-Ranges", "bytes")
                        self.send_header("Content-Range", f"bytes {sb}-{eb}/{len(cls.bigger_blob)}")
                        self.send_header("Content-Length", str(len(part_b)))
                        self.send_header("Connection", "close")
                        self.end_headers()
                        self.wfile.write(part_b)
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Content-Length", str(len(cls.bigger_blob)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(cls.bigger_blob)
                    return

                self.send_response(404)
                self.send_header("Connection", "close")
                self.end_headers()

        cls.origin_srv = _ThreadedHTTPServer(("127.0.0.1", 0), _MultiRoleHandler)
        cls.origin_port = int(cls.origin_srv.server_address[1])
        cls.origin_thread = threading.Thread(target=cls.origin_srv.serve_forever, daemon=True)
        cls.origin_thread.start()

        dns_map = {
            "gfs.mega.aether.test": "127.0.0.1",
            "api.mega.aether.test": "127.0.0.1",
            "node1.hoster.aether.test": "127.0.0.1",
            "node2.hoster.aether.test": "127.0.0.1",
            "cdn.aether.test": "127.0.0.1",
            "energycdn.aether.test": "127.0.0.1",
        }
        cls.socks_rot = _LoopbackSocks5Server(
            require_auth=True,
            accept_any_auth=True,
            dns_overrides=dns_map,
        )
        cls.socks1 = _LoopbackSocks5Server(
            require_auth=True,
            expected_user="s1user",
            expected_pass="S1Pass#Secret",
            dns_overrides=dns_map,
        )
        cls.socks2 = _LoopbackSocks5Server(
            require_auth=True,
            expected_user="s2user",
            expected_pass="S2Pass@Secret",
            dns_overrides=dns_map,
        )
        cls.http_proxy = _LoopbackHttpProxyServer(
            expected_user="hpuser",
            expected_pass="HpPass!Secret",
            dns_overrides=dns_map,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.http_proxy.close()
        cls.socks2.close()
        cls.socks1.close()
        cls.socks_rot.close()
        cls.origin_srv.shutdown()
        cls.origin_srv.server_close()

    def test_adaptive_http_slice_scaling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "slice.db")
            st = AppSettings(download_dir=tmp, speed_limit_kbps=0, notifications=False)
            mgr = DownloadManager(db, st)
            try:
                self.assertEqual(mgr._adaptive_http_slice_bytes(0), HTTP_SLICE_BASE)
                self.assertEqual(mgr._adaptive_http_slice_bytes(3 * 1024 * 1024), HTTP_SLICE_MID)
                self.assertEqual(mgr._adaptive_http_slice_bytes(20 * 1024 * 1024), HTTP_SLICE_MAX)
                self.assertEqual(mgr._limiter.effective_flush_bytes(20 * 1024 * 1024), HTTP_SLICE_MAX)

                st_lim = AppSettings(download_dir=tmp, speed_limit_kbps=512, notifications=False)
                mgr.update_settings(st_lim)
                self.assertEqual(mgr._adaptive_http_slice_bytes(20 * 1024 * 1024), HTTP_SLICE_THROTTLED)
                self.assertLessEqual(mgr._limiter.effective_flush_bytes(20 * 1024 * 1024), HTTP_SLICE_THROTTLED)
            finally:
                mgr.shutdown()
                db.close()

    def test_mega_mid_file_509_proxy_failover_and_exact_sha256_resume(self) -> None:
        import aether_dl.mega_engine as mega_mod

        with self.socks2.lock:
            type(self).mega_socks2_baseline = len(self.socks2.events)

        api_ep = f"http://api.mega.aether.test:{self.origin_port}/cs"
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "mega_rot.db")
            settings = AppSettings(
                download_dir=tmp,
                proxy_mode="always_proxy",
                chunks_per_download=3,  # Exercises parallel Range MEGA -> mid-file 509 -> Proxy 2 parallel resume!
                auto_extract=False,
                notifications=False,
            )
            toasts: list[tuple[str, str, str]] = []
            mgr = DownloadManager(db, settings, on_toast=lambda t, m, k: toasts.append((t, m, k)))
            try:
                added = mgr.proxies.add_proxies(
                    f"socks5://s1user:S1Pass#Secret@127.0.0.1:{self.socks1.port}\n"
                    f"socks5://s2user:S2Pass@Secret@127.0.0.1:{self.socks2.port}\n"
                )
                p1_id, p2_id = added[0]["id"], added[1]["id"]

                with patch.object(mega_mod, "MEGA_API_URL", api_ep):
                    item = DownloadItem(
                        url=self.mega_url,
                        filename="MEGA File",
                        save_dir=tmp,
                        engine="mega",
                    )
                    mgr.enqueue_items([item])
                    done = _wait_for_status(mgr, item.id, ("completed", "failed", "paused"), timeout=20.0)

                self.assertEqual(done["status"], "completed", done)
                out_file = Path(tmp) / done["filename"]
                self.assertEqual(out_file.name, "mega_failover.bin")
                self.assertEqual(hashlib.sha256(out_file.read_bytes()).hexdigest(), self.mega_sha)

                # Proxy 1 got MEGA cooldown; Proxy 2 completed the remaining bytes with zero secret leaks!
                self.assertGreater(mgr.quotas.get_active_cooldown("mega", p1_id), time.time())
                self.assertEqual(mgr.quotas.get_active_cooldown("mega", p2_id), 0.0)
                self.assertEqual(done["route_id"], p2_id)
                self.assertTrue(len(toasts) >= 1)
                for _t, msg, _k in toasts:
                    self.assertNotIn("S1Pass#Secret", msg)
                    self.assertNotIn("S2Pass@Secret", msg)
            finally:
                mgr.shutdown()
                db.close()

    def test_concurrent_direct_uninterrupted_while_ip_bound_hoster_rotates_and_reresolves(self) -> None:
        with self.state_lock:
            self.ip_bound_reqs.clear()

        resolve_calls: list[str | None] = []

        def _fake_resolve_1fichier(
            orig_url: str,
            *,
            debrid_provider: str = "none",
            debrid_api_key: str = "",
            cookies: Any = None,
            proxy_url: str | None = None,
            raise_on_cooldown: bool = False,
        ) -> list[GrabbedItem]:
            resolve_calls.append(proxy_url)
            if not proxy_url:
                if raise_on_cooldown:
                    raise HostCooldownDetected("1fichier", 600, "Wait 10 minutes on direct IP")
                return [GrabbedItem(url=orig_url, filename="1fichier", status="error", error="Wait 10m")]
            return [
                GrabbedItem(
                    url=orig_url,
                    resolved_url=f"http://node2.hoster.aether.test:{self.origin_port}/dl_token/proxy_ok",
                    filename="hoster_pack.bin",
                    size_bytes=len(self.http_blob),
                    status="ready",
                    host_key="1fichier",
                )
            ]

        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "conc.db")
            settings = AppSettings(
                download_dir=tmp,
                max_concurrent=3,
                proxy_mode="auto_rotate",
                auto_extract=False,
                notifications=False,
            )
            mgr = DownloadManager(db, settings)
            try:
                p_rec = mgr.proxies.add_proxies(
                    f"socks5://s1user:S1Pass#Secret@127.0.0.1:{self.socks1.port}"
                )[0]

                dl_direct = DownloadItem(
                    url=f"http://127.0.0.1:{self.origin_port}/steady_no_range.bin",
                    filename="steady_direct.bin",
                    save_dir=tmp,
                    engine="http",
                )
                dl_hoster = DownloadItem(
                    url="https://1fichier.com/?fileabc99",
                    resolved_url=f"http://127.0.0.1:{self.origin_port}/dl_token/direct_blocked",
                    filename="stale_name.bin",
                    save_dir=tmp,
                    engine="http",
                    host_key="1fichier",
                )

                with patch("aether_dl.downloader.resolve_file_host", side_effect=_fake_resolve_1fichier):
                    mgr.enqueue_items([dl_direct, dl_hoster])
                    res_b = _wait_for_status(mgr, dl_hoster.id, ("completed", "failed", "paused"), timeout=15.0)
                    res_a = _wait_for_status(mgr, dl_direct.id, ("completed", "failed", "paused"), timeout=15.0)

                # Download B hit 429 on direct_blocked, cleared resolved_url, re-resolved via socks1, and completed!
                self.assertEqual(res_b["status"], "completed", res_b)
                self.assertEqual(res_b["route_id"], p_rec["id"])
                self.assertNotIn("S1Pass#Secret", res_b["route_label"])
                self.assertTrue(any(p and "socks5h://" in p for p in resolve_calls), resolve_calls)
                self.assertEqual(
                    hashlib.sha256((Path(tmp) / res_b["filename"]).read_bytes()).hexdigest(),
                    self.http_sha,
                )

                # Concurrent Download A on Direct completed cleanly with zero interruption!
                self.assertEqual(res_a["status"], "completed", res_a)
                self.assertEqual(res_a["route_id"], "direct")
                self.assertEqual(res_a["route_label"], "")
                self.assertEqual(
                    hashlib.sha256((Path(tmp) / "steady_direct.bin").read_bytes()).hexdigest(),
                    self.http_sha,
                )
            finally:
                mgr.shutdown()
                db.close()

    def test_dead_proxy_quarantine_failover_and_secret_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "deadp.db")
            settings = AppSettings(
                download_dir=tmp,
                proxy_mode="always_proxy",
                auto_extract=False,
                notifications=False,
            )
            mgr = DownloadManager(db, settings)
            try:
                added = mgr.proxies.add_proxies(
                    "http://deaduser:DeadTopSecret99@127.0.0.1:1\n"
                    f"http://hpuser:HpPass!Secret@127.0.0.1:{self.http_proxy.port}\n"
                )
                dead_id, live_id = added[0]["id"], added[1]["id"]
                mgr.proxies.update_proxy(dead_id, {"priority": 50})

                dl = DownloadItem(
                    url=f"http://cdn.aether.test:{self.origin_port}/dl_token/ok_via_http_proxy",
                    filename="failover_http.bin",
                    save_dir=tmp,
                    engine="http",
                )
                mgr.enqueue_items([dl])
                done = _wait_for_status(mgr, dl.id, ("completed", "failed"), timeout=15.0)
                self.assertEqual(done["status"], "completed", done)
                self.assertEqual(done["route_id"], live_id)
                self.assertTrue(mgr.proxies.is_quarantined(dead_id))
                self.assertFalse(mgr.proxies.is_quarantined(live_id))
                self.assertEqual(
                    hashlib.sha256((Path(tmp) / "failover_http.bin").read_bytes()).hexdigest(),
                    self.http_sha,
                )

                ui_json = json.dumps(mgr.proxies.list_proxies(for_ui=True))
                self.assertNotIn("DeadTopSecret99", ui_json)
                self.assertNotIn("HpPass!Secret", ui_json)
            finally:
                mgr.shutdown()
                db.close()

    def test_safe_reconnect_gate_waits_for_non_resumable_download_and_recovers_quota(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ip_file = Path(tmp) / "current_ip.txt"
            ip_file.write_text("203.0.113.10", encoding="utf-8")
            script_ts_file = Path(tmp) / "reconnect_ran_at.txt"
            release_ev = threading.Event()
            type(self).ip_state_file = str(ip_file)  # type: ignore[attr-defined]
            type(self).steady_release_ev = release_ev  # type: ignore[attr-defined]
            try:
                reconnect_cmd = (
                    f'"{sys.executable}" -c "import time, pathlib; '
                    f"pathlib.Path({str(script_ts_file)!r}).write_text(str(time.monotonic())); "
                    f"pathlib.Path({str(ip_file)!r}).write_text('203.0.113.99')\""
                )
                db = Database(Path(tmp) / "reconn.db")
                settings = AppSettings(
                    download_dir=tmp,
                    max_concurrent=3,
                    proxy_mode="auto_rotate",
                    reconnect_enabled=True,
                    reconnect_command=reconnect_cmd,
                    # Even with reconnect_wait_for_active=False, non-resumable Download A MUST NOT be interrupted!
                    reconnect_wait_for_active=False,
                    auto_extract=False,
                    notifications=False,
                )
                mgr = DownloadManager(db, settings)
                mgr._ip_probe_url = f"http://127.0.0.1:{self.origin_port}/ip"
                mgr._reconnect_poll_interval = 0.05
                try:
                    dl_non_resumable = DownloadItem(
                        url=f"http://127.0.0.1:{self.origin_port}/steady_no_range.bin",
                        filename="non_resumable.bin",
                        save_dir=tmp,
                        engine="http",
                        supports_range=False,
                    )
                    mgr.enqueue_items([dl_non_resumable])

                    # Wait until dl_non_resumable is actively streaming
                    deadline_start = time.monotonic() + 5.0
                    while time.monotonic() < deadline_start:
                        row_a = next(
                            d for d in mgr.get_snapshot()["downloads"] if d["id"] == dl_non_resumable.id
                        )
                        if row_a["downloaded_bytes"] > 0 and row_a["status"] == "downloading":
                            break
                        time.sleep(0.02)

                    # Interactive test_reconnect() MUST safely refuse while Download A is active!
                    refused = mgr.test_reconnect()
                    self.assertFalse(refused["ok"])
                    self.assertFalse(script_ts_file.exists())

                    # Enqueue Download B which immediately hits HTTP 429 on old IP 203.0.113.10
                    dl_quota = DownloadItem(
                        url=f"http://127.0.0.1:{self.origin_port}/reconnect_gated.bin",
                        filename="after_reconnect.bin",
                        save_dir=tmp,
                        engine="http",
                        host_key="1fichier",
                    )
                    mgr.enqueue_items([dl_quota])
                    time.sleep(0.15)
                    self.assertFalse(script_ts_file.exists())
                    release_ev.set()

                    done_a = _wait_for_status(mgr, dl_non_resumable.id, ("completed", "failed", "paused"), timeout=15.0)
                    a_finished_mono = time.monotonic()
                    done_b = _wait_for_status(mgr, dl_quota.id, ("completed", "failed", "paused"), timeout=15.0)

                    self.assertEqual(done_a["status"], "completed", done_a)
                    self.assertEqual(done_b["status"], "completed", done_b)
                    self.assertTrue(script_ts_file.exists())
                    ran_mono = float(script_ts_file.read_text(encoding="utf-8").strip())
                    # Reconnect script ran strictly AFTER non-resumable Download A finished (within clock jitter)!
                    self.assertGreaterEqual(ran_mono + 0.12, a_finished_mono - 0.15)
                    self.assertEqual(mgr.quotas.get_active_cooldown("1fichier", "direct"), 0.0)
                    self.assertEqual(
                        hashlib.sha256((Path(tmp) / "non_resumable.bin").read_bytes()).hexdigest(),
                        self.http_sha,
                    )
                    self.assertEqual(
                        hashlib.sha256((Path(tmp) / "after_reconnect.bin").read_bytes()).hexdigest(),
                        self.http_sha,
                    )
                finally:
                    release_ev.set()
                    mgr.shutdown()
                    db.close()
            finally:
                release_ev.set()
                type(self).steady_release_ev = None  # type: ignore[attr-defined]
                type(self).ip_state_file = None  # type: ignore[attr-defined]

    def test_ytdlp_proxy_opt_and_earliest_route_quota_auto_resume(self) -> None:
        captured_ydl_opts: list[dict[str, Any]] = []

        class _FakeYoutubeDL:
            def __init__(self, opts: dict[str, Any]) -> None:
                captured_ydl_opts.append(dict(opts))
                self.opts = opts

            def __enter__(self) -> "_FakeYoutubeDL":
                return self

            def __exit__(self, *_a: object) -> None:
                return None

            def extract_info(self, url: str, download: bool = True) -> dict[str, Any]:
                outtmpl = str(self.opts["outtmpl"]).replace("%%", "%")
                target = Path(outtmpl.replace("%(ext)s", "mp4"))
                target.write_bytes(b"fake-mp4-stream")
                for hk in self.opts.get("progress_hooks", []):
                    hk({"status": "finished", "filename": str(target), "total_bytes": 15})
                return {"id": "vid1", "ext": "mp4"}

            def prepare_filename(self, _info: dict[str, Any]) -> str:
                return ""

        class _FakeYtdlpMod:
            YoutubeDL = _FakeYoutubeDL

        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "ydl_q.db")
            st = AppSettings(
                download_dir=tmp,
                proxy_mode="always_proxy",
                quota_auto_resume=True,
                auto_extract=False,
                notifications=False,
            )
            mgr = DownloadManager(db, st)
            try:
                p_rec = mgr.proxies.add_proxies(
                    f"socks5://s1user:S1Pass#Secret@127.0.0.1:{self.socks1.port}"
                )[0]
                pid = p_rec["id"]

                with patch("aether_dl.downloader.yt_dlp", _FakeYtdlpMod):
                    ydl_item = DownloadItem(
                        url="https://video.example.org/watch?v=abc",
                        filename="clip.mp4",
                        save_dir=tmp,
                        engine="ytdlp",
                    )
                    mgr.enqueue_items([ydl_item])
                    done_ydl = _wait_for_status(mgr, ydl_item.id, ("completed", "failed"), timeout=10.0)
                self.assertEqual(done_ydl["status"], "completed", done_ydl)
                self.assertEqual(done_ydl["route_id"], pid)
                self.assertGreaterEqual(len(captured_ydl_opts), 1)
                self.assertTrue(str(captured_ydl_opts[0].get("proxy") or "").startswith("socks5h://"))

                # All routes exhausted -> pauses with earliest cooldown & auto-resumes when earliest route expires
                st_auto = AppSettings(
                    download_dir=tmp,
                    proxy_mode="auto_rotate",
                    quota_auto_resume=True,
                    auto_extract=False,
                    notifications=False,
                )
                mgr.update_settings(st_auto)
                mgr.quotas.set_cooldown("1fichier", 3600, "Direct 1h wait", route_id="direct")
                # Set a short 5s cooldown on pid (then backdate to expire in 0.15s in SQLite)
                soon = time.time() + 0.15
                db.set_host_cooldown("1fichier", soon, "Proxy short wait", exact=True, route_id=pid)
                mgr.quotas._invalidate_cache()

                q_item = DownloadItem(
                    url="https://1fichier.com/?shortwait",
                    resolved_url=f"http://node1.hoster.aether.test:{self.origin_port}/dl_token/ok_after_short_wait",
                    filename="resumed_via_proxy.bin",
                    save_dir=tmp,
                    engine="http",
                    host_key="1fichier",
                    status="paused",
                    quota_reset_at=soon,
                )
                mgr.enqueue_items([q_item])
                done_q = _wait_for_status(mgr, q_item.id, ("completed", "failed"), timeout=10.0)
                self.assertEqual(done_q["status"], "completed", done_q)
                self.assertEqual(done_q["route_id"], pid)
                # Direct's 1h cooldown remained untouched while Proxy resumed!
                self.assertGreater(mgr.quotas.get_active_cooldown("1fichier", "direct"), time.time() + 1800)
            finally:
                mgr.shutdown()
                db.close()

    def test_ip_bound_hoster_mid_file_range_failover_reresolves_and_resumes_exact_offset(self) -> None:
        with self.state_lock:
            self.range_failover_reqs.clear()

        resolve_proxies: list[str | None] = []

        def _resolve_midfile_1fichier(
            orig_url: str,
            *,
            debrid_provider: str = "none",
            debrid_api_key: str = "",
            cookies: Any = None,
            proxy_url: str | None = None,
            raise_on_cooldown: bool = False,
        ) -> list[GrabbedItem]:
            resolve_proxies.append(proxy_url)
            if not proxy_url:
                raise AssertionError("Direct route already had resolved_url; re-resolve must run on failover proxy!")
            return [
                GrabbedItem(
                    url=orig_url,
                    resolved_url=f"http://node2.hoster.aether.test:{self.origin_port}/range_failover_dl/node2_resume",
                    filename="different_suggested_name.bin",
                    size_bytes=len(self.http_blob),
                    supports_range=True,
                    status="ready",
                    host_key="1fichier",
                )
            ]

        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "midrange.db")
            st = AppSettings(
                download_dir=tmp,
                proxy_mode="auto_rotate",
                chunks_per_download=4,
                auto_extract=False,
                notifications=False,
            )
            mgr = DownloadManager(db, st)
            try:
                p_rec = mgr.proxies.add_proxies(
                    f"socks5://s1user:S1Pass#Secret@127.0.0.1:{self.socks1.port}"
                )[0]
                p1_id = p_rec["id"]

                dl = DownloadItem(
                    url="https://1fichier.com/?midfile_range99",
                    resolved_url=f"http://127.0.0.1:{self.origin_port}/range_failover_dl/node1_cut",
                    filename="midrange_target.bin",
                    save_dir=tmp,
                    engine="http",
                    host_key="1fichier",
                    supports_range=True,
                )
                with patch("aether_dl.downloader.resolve_file_host", side_effect=_resolve_midfile_1fichier):
                    mgr.enqueue_items([dl])
                    done = _wait_for_status(mgr, dl.id, ("completed", "failed", "paused"), timeout=15.0)

                self.assertEqual(done["status"], "completed", done)
                self.assertEqual(done["route_id"], p1_id)
                self.assertEqual(done["filename"], "midrange_target.bin")
                self.assertEqual(len(resolve_proxies), 1)
                self.assertTrue(str(resolve_proxies[0] or "").startswith("socks5h://"))

                out_bytes = (Path(tmp) / "midrange_target.bin").read_bytes()
                self.assertEqual(hashlib.sha256(out_bytes).hexdigest(), self.http_sha)

                with self.state_lock:
                    reqs = list(self.range_failover_reqs)
                node2_reqs = [r for r in reqs if r[0] == "node2_resume"]
                self.assertEqual(len(node2_reqs), 1, reqs)
                # Node 2 resumed strictly from 300_000 byte offset with empty If-Range (never re-downloaded byte 0)!
                self.assertEqual(node2_reqs[0][1], "bytes=300000-")
                self.assertEqual(node2_reqs[0][2], "")
                self.assertGreater(mgr.quotas.get_active_cooldown("1fichier", "direct"), time.time())
                self.assertEqual(mgr.quotas.get_active_cooldown("1fichier", p1_id), 0.0)
            finally:
                mgr.shutdown()
                db.close()

    def test_clear_host_cooldown_per_route_and_resume_retry_force_start_overrides(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "cd_routes.db")
            st = AppSettings(
                download_dir=tmp,
                proxy_mode="always_proxy",
                quota_auto_resume=False,
                auto_extract=False,
                notifications=False,
            )
            mgr = DownloadManager(db, st)
            try:
                added = mgr.proxies.add_proxies(
                    f"socks5://s1user:S1Pass#Secret@127.0.0.1:{self.socks1.port}\n"
                    f"socks5://s2user:S2Pass@Secret@127.0.0.1:{self.socks2.port}\n"
                )
                p1_id, p2_id = added[0]["id"], added[1]["id"]

                # 1. clear_host_cooldown(host_key, route_id=...): clearing non-candidate 'direct' under always_proxy
                # keeps item paused and updates quota_reset_at to earliest proxy reset; clearing p2 wakes it!
                t_direct = mgr.quotas.set_cooldown("1fichier", 120, "Direct wait", route_id="direct")
                t_p1 = mgr.quotas.set_cooldown("1fichier", 900, "P1 wait", route_id=p1_id)
                mgr.quotas.set_cooldown("1fichier", 1800, "P2 wait", route_id=p2_id)

                paused_it = DownloadItem(
                    url="https://1fichier.com/?cd_route_test",
                    resolved_url=f"http://node2.hoster.aether.test:{self.origin_port}/dl_token/cd_route_ok",
                    filename="cd_route.bin",
                    save_dir=tmp,
                    engine="http",
                    host_key="1fichier",
                    status="paused",
                    quota_reset_at=t_direct,
                )
                mgr.enqueue_items([paused_it])

                woken_direct = mgr.clear_host_cooldown("1fichier", route_id="direct")
                self.assertEqual(woken_direct, 0)
                snap_still_paused = next(d for d in mgr.get_snapshot()["downloads"] if d["id"] == paused_it.id)
                self.assertEqual(snap_still_paused["status"], "paused")
                self.assertAlmostEqual(snap_still_paused["quota_reset_at"], t_p1, delta=2.0)

                woken_p2 = mgr.clear_host_cooldown("1fichier", route_id=p2_id)
                self.assertEqual(woken_p2, 1)
                done_p2 = _wait_for_status(mgr, paused_it.id, ("completed", "failed"), timeout=15.0)
                self.assertEqual(done_p2["status"], "completed", done_p2)
                self.assertEqual(done_p2["route_id"], p2_id)
                self.assertGreater(mgr.quotas.get_active_cooldown("1fichier", p1_id), time.time() + 300)

                # 2. force_start under always_proxy when ALL proxies are in cooldown clears cooldowns before worker start
                mgr.quotas.set_cooldown("1fichier", 3600, "P1 1h", route_id=p1_id)
                mgr.quotas.set_cooldown("1fichier", 3600, "P2 1h", route_id=p2_id)
                fs_it = DownloadItem(
                    url="https://1fichier.com/?force_start_cd",
                    resolved_url=f"http://node1.hoster.aether.test:{self.origin_port}/dl_token/fs_ok",
                    filename="force_started.bin",
                    save_dir=tmp,
                    engine="http",
                    host_key="1fichier",
                    status="paused",
                    quota_reset_at=time.time() + 3600,
                )
                mgr.enqueue_items([fs_it])
                mgr.force_start(fs_it.id)
                done_fs = _wait_for_status(mgr, fs_it.id, ("completed", "failed"), timeout=15.0)
                self.assertEqual(done_fs["status"], "completed", done_fs)
                self.assertIn(done_fs["route_id"], (p1_id, p2_id))

                # 3. resume & retry in auto_rotate do NOT wipe 'direct' cooldown when a healthy proxy is free
                mgr.update_settings(
                    AppSettings(
                        download_dir=tmp,
                        proxy_mode="auto_rotate",
                        quota_auto_resume=False,
                        auto_extract=False,
                        notifications=False,
                    )
                )
                mgr.quotas.set_cooldown("1fichier", 3600, "Direct 1h", route_id="direct")

                res_it = DownloadItem(
                    url="https://1fichier.com/?resume_keep_direct_cd",
                    resolved_url=f"http://node1.hoster.aether.test:{self.origin_port}/dl_token/res_ok",
                    filename="resumed_keep_cd.bin",
                    save_dir=tmp,
                    engine="http",
                    host_key="1fichier",
                    status="paused",
                    quota_reset_at=time.time() + 3600,
                )
                mgr.enqueue_items([res_it])
                mgr.resume(res_it.id)
                done_res = _wait_for_status(mgr, res_it.id, ("completed", "failed"), timeout=15.0)
                self.assertEqual(done_res["status"], "completed", done_res)
                self.assertIn(done_res["route_id"], (p1_id, p2_id))
                self.assertGreater(mgr.quotas.get_active_cooldown("1fichier", "direct"), time.time() + 1800)

                ret_it = DownloadItem(
                    url="https://1fichier.com/?retry_keep_direct_cd",
                    resolved_url=f"http://node1.hoster.aether.test:{self.origin_port}/dl_token/ret_ok",
                    filename="retried_keep_cd.bin",
                    save_dir=tmp,
                    engine="http",
                    host_key="1fichier",
                    status="failed",
                    quota_reset_at=time.time() + 3600,
                )
                mgr.enqueue_items([ret_it])
                mgr.retry(ret_it.id)
                done_ret = _wait_for_status(mgr, ret_it.id, ("completed", "failed"), timeout=15.0)
                self.assertEqual(done_ret["status"], "completed", done_ret)
                self.assertIn(done_ret["route_id"], (p1_id, p2_id))
                self.assertGreater(mgr.quotas.get_active_cooldown("1fichier", "direct"), time.time() + 1800)
            finally:
                mgr.shutdown()
                db.close()

    def test_debrid_unrestrict_link_forwards_proxy_url_when_bypass_disabled(self) -> None:
        unrestrict_calls: list[tuple[str, str, str, str | None]] = []

        def _fake_unrestrict(
            provider: str,
            api_key: str,
            url: str,
            *,
            proxy_url: str | None = None,
        ) -> GrabbedItem:
            unrestrict_calls.append((provider, api_key, url, proxy_url))
            return GrabbedItem(
                url=url,
                resolved_url=f"http://cdn.aether.test:{self.origin_port}/dl_token/debrid_via_proxy_ok",
                filename="debrid_proxied.bin",
                size_bytes=len(self.http_blob),
                supports_range=True,
                speed_tier="debrid",
                status="ready",
            )

        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "deb_proxy.db")
            st = AppSettings(
                download_dir=tmp,
                proxy_mode="always_proxy",
                proxy_bypass_debrid=False,
                debrid_provider="realdebrid",
                debrid_api_key="rd-key-777",
                auto_extract=False,
                notifications=False,
            )
            mgr = DownloadManager(db, st)
            try:
                p_rec = mgr.proxies.add_proxies(
                    f"socks5://s1user:S1Pass#Secret@127.0.0.1:{self.socks1.port}"
                )[0]
                p1_id = p_rec["id"]

                with patch("aether_dl.debrid.unrestrict_link", side_effect=_fake_unrestrict):
                    # Case A: Unresolved Debrid Direct item -> initial re-resolution in _download_http
                    deb_unresolved = DownloadItem(
                        url="https://custom-premium-host.example/file/111",
                        resolved_url="https://custom-premium-host.example/file/111",
                        filename="deb_init.bin",
                        package_name="Debrid (Real-Debrid)",
                        save_dir=tmp,
                        engine="http",
                        quality_label="Debrid Direct",
                    )
                    # Case B: Expired Debrid CDN link returning HTTP 410 -> _refresh_expired_host_url
                    deb_expired = DownloadItem(
                        url="https://custom-premium-host.example/file/222",
                        resolved_url=f"http://cdn.aether.test:{self.origin_port}/expired_debrid_410",
                        filename="deb_refreshed.bin",
                        package_name="Debrid (Real-Debrid)",
                        save_dir=tmp,
                        engine="http",
                        quality_label="Debrid Direct",
                    )
                    mgr.enqueue_items([deb_unresolved, deb_expired])
                    done_a = _wait_for_status(mgr, deb_unresolved.id, ("completed", "failed"), timeout=15.0)
                    done_b = _wait_for_status(mgr, deb_expired.id, ("completed", "failed"), timeout=15.0)

                self.assertEqual(done_a["status"], "completed", done_a)
                self.assertEqual(done_b["status"], "completed", done_b)
                self.assertEqual(done_a["route_id"], p1_id)
                self.assertEqual(done_b["route_id"], p1_id)
                self.assertEqual(len(unrestrict_calls), 2, unrestrict_calls)
                for prov, key, _u, purl in unrestrict_calls:
                    self.assertEqual(prov, "realdebrid")
                    self.assertEqual(key, "rd-key-777")
                    self.assertTrue(str(purl or "").startswith("socks5h://"), purl)
            finally:
                mgr.shutdown()
                db.close()

    def test_qc_backend_pass1_always_proxy_isolation_captured_affinity_and_cross_node_size_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "qc_dl_pass1.db")
            st_always = AppSettings(
                download_dir=tmp,
                proxy_mode="always_proxy",
                quota_auto_resume=False,
                auto_extract=False,
                notifications=False,
            )
            mgr = DownloadManager(db, st_always)
            try:
                # 1. always_proxy with 0 healthy proxies fails cleanly without EVER touching origin via Direct IP!
                with self.state_lock:
                    self.ip_bound_reqs.clear()
                dl_no_proxy = DownloadItem(
                    url=f"http://cdn.aether.test:{self.origin_port}/dl_token/must_not_leak_direct",
                    filename="no_direct_leak.bin",
                    save_dir=tmp,
                    engine="http",
                )
                mgr.enqueue_items([dl_no_proxy])
                res_fail = _wait_for_status(mgr, dl_no_proxy.id, ("completed", "failed"), timeout=10.0)
                self.assertEqual(res_fail["status"], "failed", res_fail)
                with self.state_lock:
                    self.assertNotIn("must_not_leak_direct", self.ip_bound_reqs)

                # 2. Captured item with {session}+{rand} rotating proxy + energycdn domain + global-quota URL
                # reuses the exact sticky token & credentials instead of minting new exit IP or bypassing as Debrid!
                rot_rec = mgr.proxies.add_proxies(
                    f"socks5h://sess-{{session}}:pw-{{rand}}@127.0.0.1:{self.socks_rot.port}"
                )[0]
                minted = mgr.proxies.select_route(st_always, host_key="1fichier")
                mgr.quotas.set_cooldown("gdrive", 1800, "Cooldown on token", route_id=minted.route_id)

                mgr.update_settings(
                    AppSettings(
                        download_dir=tmp,
                        proxy_mode="auto_rotate",
                        proxy_bypass_debrid=True,
                        quota_auto_resume=False,
                        auto_extract=False,
                        notifications=False,
                    )
                )
                with self.socks_rot.lock:
                    ev_base = len(self.socks_rot.events)

                dl_cap = DownloadItem(
                    url="https://drive.google.com/file/d/captured123/view",
                    resolved_url=f"http://energycdn.aether.test:{self.origin_port}/dl_token/captured_sticky_ok",
                    filename="captured_sticky.bin",
                    save_dir=tmp,
                    engine="http",
                    quality_label="Captured",
                    host_key="gdrive",
                    route_id=minted.route_id,
                    route_label=minted.label,
                )
                mgr.enqueue_items([dl_cap])
                done_cap = _wait_for_status(mgr, dl_cap.id, ("completed", "failed"), timeout=15.0)
                self.assertEqual(done_cap["status"], "completed", done_cap)
                self.assertEqual(done_cap["route_id"], minted.route_id)
                with self.socks_rot.lock:
                    new_evs = list(self.socks_rot.events[ev_base:])
                self.assertGreaterEqual(len(new_evs), 1)
                self.assertEqual(new_evs[-1]["user"], minted.username)
                self.assertEqual(new_evs[-1]["pass"], minted.password)

                # 3. Cross-node size mismatch guard: Node 1 cuts at 300_000 / 524_288 -> 429;
                # Node 2 resolves with modified size 600_000 -> discards stale part and downloads clean 600_000 file!
                def _resolve_bigger_mirror(
                    orig_url: str,
                    *,
                    debrid_provider: str = "none",
                    debrid_api_key: str = "",
                    cookies: Any = None,
                    proxy_url: str | None = None,
                    raise_on_cooldown: bool = False,
                ) -> list[GrabbedItem]:
                    return [
                        GrabbedItem(
                            url=orig_url,
                            resolved_url=f"http://node2.hoster.aether.test:{self.origin_port}/bigger_mirror.bin",
                            filename="size_changed.bin",
                            size_bytes=len(self.bigger_blob),
                            supports_range=True,
                            status="ready",
                            host_key="1fichier",
                        )
                    ]

                mgr.proxies.clear_proxies()
                p1_id = mgr.proxies.add_proxies(
                    f"socks5://s1user:S1Pass#Secret@127.0.0.1:{self.socks1.port}"
                )[0]["id"]
                mgr.quotas.clear_cooldown("1fichier")

                dl_sz = DownloadItem(
                    url="https://1fichier.com/?size_changed_on_mirror",
                    resolved_url=f"http://127.0.0.1:{self.origin_port}/range_failover_dl/node1_cut",
                    filename="size_changed.bin",
                    save_dir=tmp,
                    engine="http",
                    host_key="1fichier",
                    supports_range=True,
                )
                with patch("aether_dl.downloader.resolve_file_host", side_effect=_resolve_bigger_mirror):
                    mgr.enqueue_items([dl_sz])
                    done_sz = _wait_for_status(mgr, dl_sz.id, ("completed", "failed", "paused"), timeout=15.0)
                self.assertEqual(done_sz["status"], "completed", done_sz)
                self.assertEqual(done_sz["route_id"], p1_id)
                out_bigger = (Path(tmp) / "size_changed.bin").read_bytes()
                self.assertEqual(len(out_bigger), len(self.bigger_blob))
                self.assertEqual(hashlib.sha256(out_bigger).hexdigest(), self.bigger_sha)
            finally:
                mgr.shutdown()
                db.close()


if __name__ == "__main__":
    unittest.main()
