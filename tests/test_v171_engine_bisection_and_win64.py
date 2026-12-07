# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""v1.7.1 engine failure-injection & 64-bit Windows handle/path verification suite.

Covers:
1. Dynamic end-game straggler tail-bisection failure-injection races (Scenarios A, B, C):
   - Stealer HTTP 503, HTTP 429 (with & without Retry-After), and ConnectError/TCP-reset rescue
     after shrinking `victim["end"] = mid - 1` in both `_run_multi_chunk_http` and
     `_run_stream_first_dynamic_http`.
   - Victim chunk completion vs live bisection & `in_flight_end` zero-gap / zero-overlap invariant.
   - Mid-bisection `_QuotaCooldownError` & `ProxyError` route failover preserving 12 dynamically
     bisected chunks (`len(saved_chunks) != num_chunks`) without wiping `.aetherpart`.
2. 64-bit Windows `ctypes` `HANDLE > 0x7FFFFFFF` (`0x0000000180001234`), `ERROR_IO_PENDING` (`997`),
   >4 GiB offsets, NUL-byte preservation, and partial read/write loop assembly in `downloader` and
   `mega_engine` using real C-ABI `ctypes.CFUNCTYPE` callbacks.
3. Windows path & socket safety across `yt-dlp` (`outtmpl` `%` escaping), `7z`/`unrar`/`bsdtar`,
   BitTorrent RPC port picking (`SO_EXCLUSIVEADDRUSE`, no `SO_REUSEADDR`) & `save_dir` formatting,
   `file://` `.torrent` URIs, `proxy_manager`, `database`, `quotas`, `net_utils`, and `models`.
"""

from __future__ import annotations

import base64
import ctypes
import hashlib
import http.server
import io
import os
import re
import socket
import sys
import tempfile
import threading
import time
import types
import unittest
import urllib.parse
import zipfile
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import httpx

import aether_dl.downloader as dl_mod
import aether_dl.mega_engine as mega_mod
import aether_dl.models as models_mod
import aether_dl.proxy_manager as pm_mod
import aether_dl.torrent_engine as te_mod
from aether_dl.database import Database
from aether_dl.downloader import (
    CHUNK_THRESHOLD_BYTES,
    DownloadManager,
    _archive_stem,
    _norm_cli_path,
    _pread_bytes,
    _pwrite_all,
    _safe_extract_zip,
    _try_bisect_straggler,
)
from aether_dl.link_analyzer import extract_urls
from aether_dl.models import DownloadItem, GrabbedItem
from aether_dl.net_utils import filename_from_url, sanitize_filename
from aether_dl.platform_utils import _WinOverlapped
from aether_dl.proxy_manager import ProxyManager, _RelayTCPServer, parse_proxy_line
from aether_dl.quotas import host_key_from_url
from tests.helpers import local_http_server, managed_download_manager, wait_for_status


def _bencode(val: Any) -> bytes:
    if isinstance(val, int):
        return f"i{val}e".encode("ascii")
    if isinstance(val, bytes):
        return f"{len(val)}:".encode("ascii") + val
    if isinstance(val, str):
        raw = val.encode("utf-8")
        return f"{len(raw)}:".encode("ascii") + raw
    if isinstance(val, list):
        return b"l" + b"".join(_bencode(v) for v in val) + b"e"
    if isinstance(val, dict):
        items = sorted(((k.encode("utf-8") if isinstance(k, str) else k), v) for k, v in val.items())
        return b"d" + b"".join(_bencode(k) + _bencode(v) for k, v in items) + b"e"
    raise TypeError(f"Unsupported bencode type: {type(val)}")


class DynamicBisectionFailureInjectionTests(unittest.TestCase):
    """Scenario A, B, and C end-game straggler tail-bisection tests."""

    def _run_multi_chunk_stealer_failure_scenario(
        self,
        *,
        failure_mode: str,
        retry_after: str | None = None,
    ) -> None:
        """Run a real loopback 2-worker download where Worker 1 finishes Chunk 1, bisects Worker 0's
        Chunk 0 into `[0..mid-1]` + Chunk 2 `[mid..initial_c0_end]`, and then fails on Chunk 2 while
        Worker 0 finishes `[0..mid-1]` and rescues Chunk 2 seamlessly."""
        payload = os.urandom(9 * 1024 * 1024 + 513)  # ~9 MiB odd size so initial half (4.5 MiB) > DYNAMIC_SPLIT_MIN_BYTES (4 MiB)
        expected_sha = hashlib.sha256(payload).hexdigest()
        initial_c0_end = (len(payload) // 2) - 1

        bisect_failed_ev = threading.Event()
        lock = threading.Lock()
        stats: dict[str, Any] = {
            "full_200_gets": 0,
            "bisect_failures_injected": 0,
            "bisect_rescued_206": 0,
            "bisected_start": None,
        }

        class _BisectFailureHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def handle(self) -> None:
                try:
                    super().handle()
                except (ConnectionResetError, BrokenPipeError):
                    return

            def do_GET(self) -> None:  # noqa: N802
                rng = self.headers.get("Range")
                if not rng or not rng.startswith("bytes="):
                    with lock:
                        stats["full_200_gets"] += 1
                    self.send_response(200)
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return

                m = re.match(r"bytes=(\d+)-(\d*)", rng)
                assert m is not None
                start = int(m.group(1))
                end = int(m.group(2)) if m.group(2) else (len(payload) - 1)
                end = min(end, len(payload) - 1)

                # Detect the bisected upper-half of Chunk 0: 0 < start <= initial_c0_end and end == initial_c0_end
                is_bisected_c2 = (0 < start <= initial_c0_end) and (end == initial_c0_end)
                if is_bisected_c2:
                    inject_now = False
                    with lock:
                        if stats["bisected_start"] is None:
                            stats["bisected_start"] = start
                        # Fail all attempts by the stealer (initial + 1 steal_retry = 2 attempts)
                        # before allowing the surviving worker's rescue request to succeed!
                        max_inject = 1 if (failure_mode == "429" and retry_after) else 2
                        if stats["bisect_failures_injected"] < max_inject:
                            stats["bisect_failures_injected"] += 1
                            inject_now = True
                        else:
                            stats["bisect_rescued_206"] += 1
                    # Release Worker 0 immediately so Worker 0 finishes [0..mid-1] DURING Worker 1's retry/yield!
                    bisect_failed_ev.set()
                    if inject_now:
                        if failure_mode == "reset":
                            # Abruptly drop TCP socket without HTTP status line -> httpx.RemoteProtocolError / ReadError
                            self.close_connection = True
                            try:
                                self.connection.shutdown(socket.SHUT_RDWR)
                            except OSError:
                                pass
                            return
                        code = 503 if failure_mode == "503" else 429
                        self.send_response(code)
                        if retry_after:
                            self.send_header("Retry-After", retry_after)
                        self.send_header("Content-Length", "0")
                        self.send_header("Connection", "close")
                        self.end_headers()
                        return

                body = payload[start : end + 1]
                self.send_response(206)
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Range", f"bytes {start}-{end}/{len(payload)}")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()

                if start == 0:
                    # Send initial 128 KiB of Chunk 0, pause briefly until Worker 1 finishes Chunk 1 & bisects Chunk 0,
                    # then blast the rest of [0..mid-1] at full speed so Worker 0 finishes right away!
                    head_step = min(131072, len(body))
                    try:
                        self.wfile.write(body[:head_step])
                        self.wfile.flush()
                    except OSError:
                        return
                    bisect_failed_ev.wait(timeout=4.0)
                    rem_off = head_step
                    while rem_off < len(body):
                        step = min(262144, len(body) - rem_off)
                        try:
                            self.wfile.write(body[rem_off : rem_off + step])
                            self.wfile.flush()
                        except OSError:
                            return
                        rem_off += step
                else:
                    try:
                        self.wfile.write(body)
                        self.wfile.flush()
                    except OSError:
                        return

        with local_http_server(_BisectFailureHandler) as (_srv, _port, base_url):
            with managed_download_manager(settings_overrides={"chunks_per_download": 2}) as (tmp, _db, _cfg, mgr):
                fname = f"bisect_{failure_mode}_{retry_after or 'none'}.bin"
                item = DownloadItem(
                    url=f"{base_url}/{fname}",
                    resolved_url=f"{base_url}/{fname}",
                    filename=fname,
                    save_dir=str(tmp),
                    total_bytes=len(payload),
                    supports_range=True,
                )
                mgr.enqueue_items([item])
                fin = wait_for_status(mgr, item.id, ("completed", "failed"), timeout=15.0)
                self.assertEqual(fin["status"], "completed", f"Failed ({failure_mode}): {fin.get('error')!r}")
                out_path = tmp / fname
                self.assertTrue(out_path.is_file())
                self.assertEqual(out_path.stat().st_size, len(payload))
                self.assertEqual(hashlib.sha256(out_path.read_bytes()).hexdigest(), expected_sha)
                self.assertGreaterEqual(stats["bisect_failures_injected"], 1)
                self.assertGreaterEqual(stats["bisect_rescued_206"], 1)
                self.assertEqual(stats["full_200_gets"], 0, "Must rescue bisected chunk without full-file 200 restart")

    def test_scenario_a1_multi_chunk_stealer_503_after_bisect_rescued_by_survivor(self) -> None:
        """Scenario A (HTTP 503): When stealer shrinks victim['end']=mid-1 and gets HTTP 503 on new Range,
        surviving Worker 0 rescues the re-queued bisected chunk and finishes byte-exact."""
        self._run_multi_chunk_stealer_failure_scenario(failure_mode="503")

    def test_scenario_a2_multi_chunk_stealer_429_after_bisect_rescued_by_survivor(self) -> None:
        """Scenario A (HTTP 429): Both bare 429 and short Retry-After 429 on bisected stealer yield to survivor."""
        with self.subTest(kind="429_bare"):
            self._run_multi_chunk_stealer_failure_scenario(failure_mode="429")
        with self.subTest(kind="429_short_retry_after"):
            self._run_multi_chunk_stealer_failure_scenario(failure_mode="429", retry_after="2")

    def test_scenario_a3_multi_chunk_stealer_connect_error_and_socket_reset_after_bisect(self) -> None:
        """Scenario A (ConnectError & TCP Reset): Stealer transport failure after shrinking victim['end']=mid-1
        yields bisected chunk to surviving Worker 0 without aborting or raising Incomplete chunk."""
        with self.subTest(kind="abrupt_tcp_reset"):
            self._run_multi_chunk_stealer_failure_scenario(failure_mode="reset")

        with self.subTest(kind="explicit_httpx_connect_error"):
            payload = os.urandom(9 * 1024 * 1024 + 257)
            expected_sha = hashlib.sha256(payload).hexdigest()
            initial_c0_end = (len(payload) // 2) - 1
            bisect_ev = threading.Event()
            injected_ce = [0]
            ce_lock = threading.Lock()

            class _RangeHandler(http.server.BaseHTTPRequestHandler):
                protocol_version = "HTTP/1.1"

                def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                    return

                def handle(self) -> None:
                    try:
                        super().handle()
                    except (ConnectionResetError, BrokenPipeError):
                        return

                def do_GET(self) -> None:  # noqa: N802
                    rng = self.headers.get("Range") or ""
                    m = re.match(r"bytes=(\d+)-(\d*)", rng)
                    s = int(m.group(1)) if m else 0
                    e = int(m.group(2)) if (m and m.group(2)) else (len(payload) - 1)
                    e = min(e, len(payload) - 1)
                    body = payload[s : e + 1]
                    self.send_response(206)
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Content-Range", f"bytes {s}-{e}/{len(payload)}")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    if s == 0:
                        head_n = min(131072, len(body))
                        try:
                            self.wfile.write(body[:head_n])
                            self.wfile.flush()
                        except OSError:
                            return
                        bisect_ev.wait(timeout=4.0)
                        try:
                            self.wfile.write(body[head_n:])
                            self.wfile.flush()
                        except OSError:
                            return
                    else:
                        try:
                            self.wfile.write(body)
                            self.wfile.flush()
                        except OSError:
                            return

            orig_make_client = dl_mod.make_http_client

            def _injecting_make_client(*args: Any, **kwargs: Any) -> Any:
                real_cli = orig_make_client(*args, **kwargs)
                orig_stream = real_cli.stream

                def _wrapped_stream(method: str, url: str, **s_kwargs: Any) -> Any:
                    hdrs = s_kwargs.get("headers") or {}
                    rng = hdrs.get("Range") or ""
                    m = re.match(r"bytes=(\d+)-(\d+)", rng)
                    if m:
                        s_val, e_val = int(m.group(1)), int(m.group(2))
                        if 0 < s_val <= initial_c0_end and e_val == initial_c0_end:
                            with ce_lock:
                                should_fail = injected_ce[0] < 2
                                if should_fail:
                                    injected_ce[0] += 1
                            bisect_ev.set()
                            if should_fail:
                                raise httpx.ConnectError("Simulated connection refusal on bisected Range")
                    return orig_stream(method, url, **s_kwargs)

                real_cli.stream = _wrapped_stream  # type: ignore[method-assign]
                return real_cli

            with local_http_server(_RangeHandler) as (_srv, _port, base_url):
                with patch("aether_dl.downloader.make_http_client", side_effect=_injecting_make_client):
                    with managed_download_manager(settings_overrides={"chunks_per_download": 2}) as (tmp, _db, _cfg, mgr):
                        it = DownloadItem(
                            url=f"{base_url}/ce_bisect.bin",
                            resolved_url=f"{base_url}/ce_bisect.bin",
                            filename="ce_bisect.bin",
                            save_dir=str(tmp),
                            total_bytes=len(payload),
                            supports_range=True,
                        )
                        mgr.enqueue_items([it])
                        fin = wait_for_status(mgr, it.id, ("completed", "failed"), timeout=15.0)
                        self.assertEqual(fin["status"], "completed", fin.get("error"))
                        self.assertEqual(injected_ce[0], 2)
                        self.assertEqual(hashlib.sha256((tmp / "ce_bisect.bin").read_bytes()).hexdigest(), expected_sha)

    def test_scenario_a4_stream_first_dynamic_stealer_503_and_connect_error_rescue(self) -> None:
        """Scenario A in `_run_stream_first_dynamic_http` (unprobed `total_bytes=0`): Connection 0 streams,
        Probe splits & spawns stealers, stealer bisects and hits HTTP 503 / ConnectError, survivor rescues cleanly."""
        for mode in ("503", "connect_error"):
            with self.subTest(mode=mode):
                payload = os.urandom(9 * 1024 * 1024 + 911)
                expected_sha = hashlib.sha256(payload).hexdigest()
                half_start = len(payload) // 2
                bisect_seen = threading.Event()
                lock = threading.Lock()
                stats = {"full_200_gets": 0, "injected": 0, "rescued": 0}

                class _StreamFirstBisectHandler(http.server.BaseHTTPRequestHandler):
                    protocol_version = "HTTP/1.1"

                    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                        return

                    def do_GET(self) -> None:  # noqa: N802
                        rng = self.headers.get("Range")
                        if not rng:
                            with lock:
                                stats["full_200_gets"] += 1
                            self.send_response(200)
                            self.send_header("Accept-Ranges", "bytes")
                            self.send_header("Content-Type", "application/octet-stream")
                            self.send_header("Content-Length", str(len(payload)))
                            self.end_headers()
                            # Stream Connection 0 steadily until tail probe finishes & bisects Chunk 0!
                            off = 0
                            while off < len(payload):
                                step = min(65536, len(payload) - off)
                                try:
                                    self.wfile.write(payload[off : off + step])
                                    self.wfile.flush()
                                except OSError:
                                    return
                                off += step
                                if not bisect_seen.is_set() and off == 262144:
                                    bisect_seen.wait(timeout=5.0)
                                elif not bisect_seen.is_set() and off > 262144:
                                    bisect_seen.wait(timeout=0.04)
                            return

                        m = re.match(r"bytes=(\d+)-(\d*)", rng)
                        assert m is not None
                        s = int(m.group(1))
                        e = int(m.group(2)) if m.group(2) else (len(payload) - 1)
                        e = min(e, len(payload) - 1)

                        # Tail probe starts at half_start; any subsequent Range with 0 < s < half_start is bisected/stolen!
                        if 0 < s < half_start:
                            do_fail = False
                            with lock:
                                if stats["injected"] < 2:
                                    stats["injected"] += 1
                                    do_fail = True
                                else:
                                    stats["rescued"] += 1
                            bisect_seen.set()
                            if do_fail and mode == "503":
                                self.send_response(503)
                                self.send_header("Content-Length", "0")
                                self.send_header("Connection", "close")
                                self.end_headers()
                                return

                        body = payload[s : e + 1]
                        self.send_response(206)
                        self.send_header("Accept-Ranges", "bytes")
                        self.send_header("Content-Type", "application/octet-stream")
                        self.send_header("Content-Range", f"bytes {s}-{e}/{len(payload)}")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        try:
                            self.wfile.write(body)
                            self.wfile.flush()
                        except OSError:
                            return

                orig_make_client = dl_mod.make_http_client

                def _sf_make_client(*args: Any, **kwargs: Any) -> Any:
                    real_cli = orig_make_client(*args, **kwargs)
                    if mode != "connect_error":
                        return real_cli
                    orig_stream = real_cli.stream

                    def _wrapped_stream(method: str, url: str, **s_kwargs: Any) -> Any:
                        hdrs = s_kwargs.get("headers") or {}
                        rng = hdrs.get("Range") or ""
                        m = re.match(r"bytes=(\d+)-(\d+)", rng)
                        if m:
                            s_val = int(m.group(1))
                            if 0 < s_val < half_start:
                                with lock:
                                    should_fail = stats["injected"] < 2
                                    if should_fail:
                                        stats["injected"] += 1
                                    else:
                                        stats["rescued"] += 1
                                bisect_seen.set()
                                if should_fail:
                                    raise httpx.ConnectError("Simulated stealer ConnectError in Stream-First")
                        return orig_stream(method, url, **s_kwargs)

                    real_cli.stream = _wrapped_stream  # type: ignore[method-assign]
                    return real_cli

                with local_http_server(_StreamFirstBisectHandler) as (_srv, _port, base_url):
                    with patch("aether_dl.downloader.make_http_client", side_effect=_sf_make_client):
                        with managed_download_manager(settings_overrides={"chunks_per_download": 2}) as (tmp, _db, _cfg, mgr):
                            fname = f"sf_{mode}.bin"
                            it = DownloadItem(
                                url=f"{base_url}/{fname}",
                                filename=fname,
                                save_dir=str(tmp),
                                total_bytes=0,  # unprobed -> forces _run_stream_first_dynamic_http!
                                supports_range=False,
                            )
                            mgr.enqueue_items([it])
                            fin = wait_for_status(mgr, it.id, ("completed", "failed"), timeout=15.0)
                            self.assertEqual(fin["status"], "completed", fin.get("error"))
                            self.assertEqual(stats["full_200_gets"], 1)
                            self.assertEqual(stats["injected"], 2)
                            self.assertGreaterEqual(stats["rescued"], 1)
                            self.assertEqual(hashlib.sha256((tmp / fname).read_bytes()).hexdigest(), expected_sha)

    def test_scenario_b_victim_completes_right_at_bisect_and_in_flight_end_zero_gap_overlap(self) -> None:
        """Scenario B: Verify `in_flight_end` vs `pos` never leaves a 1-byte gap/overlap at `mid - 1` / `mid`
        and never triggers 'Incomplete chunk' under rapid concurrent live bisections."""
        # 1. Deterministic `in_flight_end` boundary checks
        total = 4 * 1024 * 1024 + 17
        chunks = [{"id": 0, "start": 0, "end": total - 1, "current": 64 * 1024}]
        # When in_flight_end already covers almost the entire chunk (< min_split_bytes left), bisect must refuse cleanly (None)
        in_flight_near_done = {0: total - 256 * 1024}
        self.assertIsNone(_try_bisect_straggler(chunks, min_split_bytes=512 * 1024, in_flight_end=in_flight_near_done))
        self.assertEqual(chunks[0]["end"], total - 1)

        # When in_flight_end is ahead of current (`pos + len(to_write)` currently inside `_pwrite_all`),
        # mid MUST be strictly above `in_flight_end[0]` and partition `[0..mid-1]` + `[mid..total-1]` with 0 gap/overlap!
        in_flight_active = {0: 600 * 1024}
        new_id = _try_bisect_straggler(chunks, min_split_bytes=512 * 1024, in_flight_end=in_flight_active)
        self.assertEqual(new_id, 1)
        self.assertGreaterEqual(chunks[0]["end"], in_flight_active[0])
        self.assertEqual(chunks[0]["end"] + 1, chunks[1]["start"])
        self.assertEqual(chunks[1]["current"], chunks[1]["start"])
        self.assertEqual(chunks[1]["end"], total - 1)

        # 2. High-contention loopback transfer forcing >= 10 live mid-stream bisections while victim flushes
        payload = os.urandom(5 * 1024 * 1024 + 1019)
        expected_sha = hashlib.sha256(payload).hexdigest()
        req_num = [0]
        req_lock = threading.Lock()

        class _AggressiveBisectHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def handle(self) -> None:
                try:
                    super().handle()
                except (ConnectionResetError, BrokenPipeError):
                    return

            def do_GET(self) -> None:  # noqa: N802
                with req_lock:
                    req_num[0] += 1
                    my_idx = req_num[0]
                rng = self.headers.get("Range") or ""
                m = re.match(r"bytes=(\d+)-(\d*)", rng)
                s = int(m.group(1)) if m else 0
                e = int(m.group(2)) if (m and m.group(2)) else (len(payload) - 1)
                e = min(e, len(payload) - 1)
                body = payload[s : e + 1]
                self.send_response(206)
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Range", f"bytes {s}-{e}/{len(payload)}")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                # Odd-numbered initial workers stream in 37 KiB unaligned slices with tiny jitter so
                # sibling workers repeatedly bisect active streams right across flush boundaries!
                step = 37888
                for off in range(0, len(body), step):
                    try:
                        self.wfile.write(body[off : off + step])
                        self.wfile.flush()
                    except OSError:
                        return
                    if my_idx <= 2:
                        time.sleep(0.004)

        orig_bisect = dl_mod._try_bisect_straggler

        def _fine_grained_bisect(
            ch_list: list[dict[str, int]],
            min_split_bytes: int = 131072,
            in_flight_end: dict[int, int] | None = None,
        ) -> int | None:
            return orig_bisect(ch_list, min_split_bytes=131072, in_flight_end=in_flight_end)

        with local_http_server(_AggressiveBisectHandler) as (_srv, _port, base_url):
            with patch("aether_dl.downloader._try_bisect_straggler", side_effect=_fine_grained_bisect):
                with managed_download_manager(settings_overrides={"chunks_per_download": 4}) as (tmp, db, _cfg, mgr):
                    it = DownloadItem(
                        url=f"{base_url}/stress_bisect.bin",
                        resolved_url=f"{base_url}/stress_bisect.bin",
                        filename="stress_bisect.bin",
                        save_dir=str(tmp),
                        total_bytes=len(payload),
                        supports_range=True,
                    )
                    mgr.enqueue_items([it])
                    fin = wait_for_status(mgr, it.id, ("completed", "failed"), timeout=15.0)
                    self.assertEqual(fin["status"], "completed", fin.get("error"))
                    out_bytes = (tmp / "stress_bisect.bin").read_bytes()
                    self.assertEqual(len(out_bytes), len(payload))
                    self.assertEqual(hashlib.sha256(out_bytes).hexdigest(), expected_sha)

                    saved = next(x for x in db.get_all_downloads() if x.id == it.id)
                    self.assertGreaterEqual(len(saved.chunks), 8)
                    self.assertTrue(DownloadManager._chunks_valid_for_file(saved.chunks, len(payload), len(payload)))
                    ordered = sorted(saved.chunks, key=lambda c: c["start"])
                    for idx_c, ch in enumerate(ordered):
                        self.assertEqual(ch["current"], ch["end"] + 1)
                        if idx_c > 0:
                            self.assertEqual(ordered[idx_c - 1]["end"] + 1, ch["start"])

    def test_scenario_c_chunks_valid_for_file_and_12_bisected_chunks_proxy_failover(self) -> None:
        """Scenario C: Verify `_chunks_valid_for_file` accepts 12 dynamically bisected chunks (started as 4)
        and mid-bisection `_QuotaCooldownError` / `ProxyError` failover resumes all 12 chunks on Proxy #2
        without wiping `.aetherpart` or re-downloading completed ranges."""
        # 1. Exhaustive `_chunks_valid_for_file` validation on 12 unsorted dynamically-bisected chunks
        total = 6 * 1024 * 1024
        sim_chunks: list[dict[str, int]] = []
        step4 = total // 4
        for i in range(4):
            s = i * step4
            e = (total - 1) if i == 3 else (s + step4 - 1)
            sim_chunks.append({"id": i, "start": s, "end": e, "current": s + 65536})
        while len(sim_chunks) < 12:
            nid = _try_bisect_straggler(sim_chunks, min_split_bytes=131072)
            self.assertIsNotNone(nid)
        self.assertEqual(len(sim_chunks), 12)
        # Note: sim_chunks list order is NOT sorted by `start` because chunks 4..11 were appended by bisection!
        starts_in_list_order = [c["start"] for c in sim_chunks]
        self.assertNotEqual(starts_in_list_order, sorted(starts_in_list_order))
        self.assertTrue(DownloadManager._chunks_valid_for_file(sim_chunks, total, total))

        # 1-byte gap -> False
        gapped = [dict(c) for c in sim_chunks]
        gapped[0]["end"] -= 1
        self.assertFalse(DownloadManager._chunks_valid_for_file(gapped, total, total))

        # 1-byte overlap -> False
        overlapped = [dict(c) for c in sim_chunks]
        overlapped[0]["end"] += 1
        self.assertFalse(DownloadManager._chunks_valid_for_file(overlapped, total, total))

        # Out-of-bounds current -> False
        bad_cur = [dict(c) for c in sim_chunks]
        bad_cur[5]["current"] = bad_cur[5]["end"] + 2
        self.assertFalse(DownloadManager._chunks_valid_for_file(bad_cur, total, total))

        # Wrong part_size -> False
        self.assertFalse(DownloadManager._chunks_valid_for_file(sim_chunks, total, total - 1))

        # 2. End-to-end proxy route failover (`_QuotaCooldownError` AND `httpx.ProxyError`) with 12 bisected chunks!
        for failover_kind in ("quota_429", "proxy_407"):
            with self.subTest(failover=failover_kind):
                payload = os.urandom(4 * 1024 * 1024 + 333)
                expected_sha = hashlib.sha256(payload).hexdigest()
                tot = len(payload)

                # Build 12 dynamically bisected chunks (started as 4, bisected to 12) where 5 chunks are 100% done
                # and 7 chunks are 50% done — pre-populated in `.aetherpart`, while the missing bytes in `payload`
                # are served ONLY by the HTTP server so wiping `.aetherpart` would corrupt or re-fetch completed ranges!
                seed_chunks: list[dict[str, int]] = []
                step_init = tot // 4
                for i in range(4):
                    s = i * step_init
                    e = (tot - 1) if i == 3 else (s + step_init - 1)
                    seed_chunks.append({"id": i, "start": s, "end": e, "current": s})
                while len(seed_chunks) < 12:
                    nid = _try_bisect_straggler(seed_chunks, min_split_bytes=65536)
                    assert nid is not None

                part_buf = bytearray(b"\xEE" * tot)
                completed_ranges: list[tuple[int, int]] = []
                pre_done = 0
                for idx_c, ch in enumerate(seed_chunks):
                    s, e = ch["start"], ch["end"]
                    if idx_c % 2 == 0:
                        # Completed non-contiguous chunk!
                        part_buf[s : e + 1] = payload[s : e + 1]
                        ch["current"] = e + 1
                        pre_done += (e - s + 1)
                        completed_ranges.append((s, e))
                    else:
                        # Partially downloaded chunk!
                        half_len = (e - s + 1) // 2
                        part_buf[s : s + half_len] = payload[s : s + half_len]
                        ch["current"] = s + half_len
                        pre_done += half_len
                        if half_len > 0:
                            completed_ranges.append((s, s + half_len - 1))

                seen_proxies: list[str | None] = []
                requested_ranges_on_p2: list[tuple[int, int]] = []
                non_range_on_p2 = [False]
                p_lock = threading.Lock()

                class _OriginHandler(http.server.BaseHTTPRequestHandler):
                    protocol_version = "HTTP/1.1"

                    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                        return

                    def do_GET(self) -> None:  # noqa: N802
                        active_p = self.headers.get("X-Test-Proxy")
                        rng = self.headers.get("Range") or ""
                        if active_p == "proxy1":
                            if failover_kind == "quota_429":
                                self.send_response(429)
                                self.send_header("Retry-After", "300")
                                self.send_header("Content-Length", "0")
                                self.end_headers()
                            else:
                                self.send_response(407)
                                self.send_header("Content-Length", "0")
                                self.end_headers()
                            return

                        m = re.match(r"bytes=(\d+)-(\d*)", rng)
                        if m is None:
                            with p_lock:
                                non_range_on_p2[0] = True
                            self.send_response(400)
                            self.send_header("Content-Length", "0")
                            self.end_headers()
                            return
                        s = int(m.group(1))
                        e = int(m.group(2)) if m.group(2) else (tot - 1)
                        e = min(e, tot - 1)
                        with p_lock:
                            requested_ranges_on_p2.append((s, e))
                        body = payload[s : e + 1]
                        self.send_response(206)
                        self.send_header("Accept-Ranges", "bytes")
                        self.send_header("Content-Range", f"bytes {s}-{e}/{tot}")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)

                orig_make_client = dl_mod.make_http_client

                def _proxy_tagging_make_client(*args: Any, **kwargs: Any) -> Any:
                    p_url = kwargs.pop("proxy_url", None)
                    with p_lock:
                        seen_proxies.append(p_url)
                    tag = "proxy1" if (p_url and "10001" in p_url) else ("proxy2" if (p_url and "10002" in p_url) else "direct")
                    hdrs = dict(kwargs.pop("headers", None) or {})
                    hdrs["X-Test-Proxy"] = tag
                    return orig_make_client(*args, proxy_url=None, headers=hdrs, **kwargs)

                with local_http_server(_OriginHandler) as (_srv, _port, base_url):
                    with (
                        patch("aether_dl.downloader.make_http_client", side_effect=_proxy_tagging_make_client),
                        patch("aether_dl.proxy_manager.is_loopback_url", return_value=False),
                    ):
                        with managed_download_manager(
                            settings_overrides={
                                "chunks_per_download": 4,  # 4 configured workers vs 12 saved bisected chunks!
                                "proxy_mode": "always_proxy",
                            }
                        ) as (tmp, db, _cfg, mgr):
                            db.upsert_proxy(
                                {
                                    "id": "p1",
                                    "label": "P1",
                                    "scheme": "http",
                                    "host": "198.51.100.1",
                                    "port": 10001,
                                    "enabled": True,
                                    "priority": 10,
                                }
                            )
                            db.upsert_proxy(
                                {
                                    "id": "p2",
                                    "label": "P2",
                                    "scheme": "http",
                                    "host": "198.51.100.2",
                                    "port": 10002,
                                    "enabled": True,
                                    "priority": 5,
                                }
                            )

                            fname = f"failover_12_{failover_kind}.bin"
                            part_path = tmp / f"{fname}.aetherpart"
                            part_path.write_bytes(bytes(part_buf))

                            # Also set supports_range=False initially on quota_429 subtest to verify our
                            # `not it_rot.supports_range and not it_rot.chunks` guard preserves `.aetherpart`!
                            it = DownloadItem(
                                url=f"{base_url}/{fname}",
                                resolved_url=f"{base_url}/{fname}",
                                filename=fname,
                                save_dir=str(tmp),
                                total_bytes=tot,
                                downloaded_bytes=pre_done,
                                supports_range=(failover_kind != "quota_429"),
                                chunks=[dict(c) for c in seed_chunks],
                            )
                            mgr.enqueue_items([it])
                            fin = wait_for_status(mgr, it.id, ("completed", "failed"), timeout=15.0)
                            self.assertEqual(fin["status"], "completed", fin.get("error"))
                            self.assertFalse(non_range_on_p2[0], "Proxy #2 MUST receive Range requests, never a full-file 200 wipe!")
                            out_file = tmp / fname
                            self.assertEqual(hashlib.sha256(out_file.read_bytes()).hexdigest(), expected_sha)

                            # Confirm both proxy1 (failed) and proxy2 (succeeded) were used
                            self.assertTrue(any(p and "10001" in p for p in seen_proxies))
                            self.assertTrue(any(p and "10002" in p for p in seen_proxies))
                            # Confirm NONE of the already-completed byte ranges were re-requested on Proxy #2!
                            for req_s, req_e in requested_ranges_on_p2:
                                for done_s, done_e in completed_ranges:
                                    overlap = min(req_e, done_e) - max(req_s, done_s) + 1
                                    self.assertLessEqual(
                                        overlap,
                                        0,
                                        f"Range ({req_s},{req_e}) overlapped already-downloaded ({done_s},{done_e})!",
                                    )

    def test_mirror_url_refresh_clears_stale_etag_and_last_modified(self) -> None:
        """When `_refresh_expired_host_url` rotates to a different CDN/mirror URL on HTTP 403/410,
        stale server-specific `etag`/`last_modified` validators must be cleared so `If-Range` on the
        new mirror does not trigger a spurious 200 OK full-file wipe."""
        payload = os.urandom(CHUNK_THRESHOLD_BYTES + 128 * 1024)
        expected_sha = hashlib.sha256(payload).hexdigest()
        saw_if_range_on_m2 = [False]

        class _MirrorRefreshHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def handle(self) -> None:
                try:
                    super().handle()
                except (ConnectionResetError, BrokenPipeError):
                    return

            def do_GET(self) -> None:  # noqa: N802
                if self.path.startswith("/expired"):
                    self.send_response(410)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if self.headers.get("If-Range"):
                    saw_if_range_on_m2[0] = True
                rng = self.headers.get("Range") or ""
                m = re.match(r"bytes=(\d+)-(\d*)", rng)
                s = int(m.group(1)) if m else 0
                e = int(m.group(2)) if (m and m.group(2)) else (len(payload) - 1)
                e = min(e, len(payload) - 1)
                body = payload[s : e + 1]
                self.send_response(206)
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("ETag", '"mirror2-etag"')
                self.send_header("Content-Range", f"bytes {s}-{e}/{len(payload)}")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with local_http_server(_MirrorRefreshHandler) as (_srv, _port, base_url):
            with managed_download_manager(settings_overrides={"chunks_per_download": 2}) as (tmp, _db, _cfg, mgr):
                part = tmp / "mirror.bin.aetherpart"
                mid = len(payload) // 2
                buf = bytearray(len(payload))
                buf[:65536] = payload[:65536]
                part.write_bytes(bytes(buf))

                it = DownloadItem(
                    url="https://pixeldrain.com/u/fake123",
                    resolved_url=f"{base_url}/expired/mirror.bin",
                    filename="mirror.bin",
                    save_dir=str(tmp),
                    total_bytes=len(payload),
                    downloaded_bytes=65536,
                    supports_range=True,
                    etag='"mirror1-stale-etag"',
                    last_modified="Wed, 21 Oct 2026 07:28:00 GMT",
                    chunks=[
                        {"id": 0, "start": 0, "end": mid - 1, "current": 65536},
                        {"id": 1, "start": mid, "end": len(payload) - 1, "current": mid},
                    ],
                )
                fresh_grab = GrabbedItem(
                    url=it.url,
                    resolved_url=f"{base_url}/fresh-mirror2/mirror.bin",
                    filename="mirror.bin",
                    size_bytes=len(payload),
                    supports_range=True,
                    status="ready",
                )
                with patch.object(mgr, "_call_resolve_file_host", return_value=[fresh_grab]):
                    mgr.enqueue_items([it])
                    fin = wait_for_status(mgr, it.id, ("completed", "failed"), timeout=12.0)
                self.assertEqual(fin["status"], "completed", fin.get("error"))
                self.assertFalse(saw_if_range_on_m2[0], "Stale mirror-1 ETag must NOT be sent as If-Range to mirror-2")
                self.assertEqual(hashlib.sha256((tmp / "mirror.bin").read_bytes()).hexdigest(), expected_sha)


class Win64CtypesOverlappedIoTests(unittest.TestCase):
    """64-bit Windows `ctypes` `HANDLE > 0x7FFFFFFF`, `ERROR_IO_PENDING` (997), and partial I/O tests."""

    def test_win64_handle_real_cfunctype_pwrite_and_pread_with_nul_bytes_and_high_offsets(self) -> None:
        """Real `ctypes.CFUNCTYPE` callbacks verify `_pwrite_all` (downloader & mega_engine) and `_pread_bytes`
        set explicit 64-bit `c_void_p` `argtypes` so `HANDLE = 0x0000000180001234` (> 0x7FFFFFFF) never raises
        `ctypes.ArgumentError: int too long to convert`, preserves embedded NUL bytes, and handles >4 GiB offsets."""
        handle_64 = 0x0000000180001234
        self.assertGreater(handle_64, 0x7FFFFFFF)

        # Sanity-prove why explicit `c_void_p` argtypes[0] is mandatory: 32-bit `c_int` truncates handle_64!
        truncated_cb = ctypes.CFUNCTYPE(ctypes.c_uint64, ctypes.c_int)(lambda h: h & 0xFFFFFFFFFFFFFFFF)
        self.assertNotEqual(truncated_cb(handle_64), handle_64)
        self.assertEqual(ctypes.c_void_p(handle_64).value, handle_64)

        sparse_disk: dict[int, int] = {}
        observed_handles: list[int] = []
        observed_offsets: list[int] = []

        # Create untyped ctypes._CFuncPtr functions (argtypes=None initially, matching fresh ctypes.windll.kernel32 attrs!)
        raw_write_proto = ctypes.CFUNCTYPE(
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.POINTER(_WinOverlapped),
        )
        raw_read_proto = ctypes.CFUNCTYPE(
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.POINTER(_WinOverlapped),
        )

        def _c_write_file(h_file: int, lp_buf: int, n_to_write: int, lp_written: Any, lp_ov: Any) -> int:
            observed_handles.append(int(h_file))
            ov = lp_ov.contents
            off64 = (int(ov.OffsetHigh) << 32) | int(ov.Offset)
            observed_offsets.append(off64)
            # Simulate partial writes (at most 517 bytes per Win32 call) to test loop offset advancement!
            actual = min(int(n_to_write), 517)
            data = ctypes.string_at(lp_buf, actual)
            for idx_b, b_val in enumerate(data):
                sparse_disk[off64 + idx_b] = b_val
            lp_written[0] = actual
            return 1

        def _c_read_file(h_file: int, lp_buf: int, n_to_read: int, lp_read: Any, lp_ov: Any) -> int:
            observed_handles.append(int(h_file))
            ov = lp_ov.contents
            off64 = (int(ov.OffsetHigh) << 32) | int(ov.Offset)
            observed_offsets.append(off64)
            # Simulate partial reads (at most 409 bytes per Win32 call)!
            actual = min(int(n_to_read), 409)
            chunk = bytearray()
            for idx_b in range(actual):
                pos_b = off64 + idx_b
                if pos_b not in sparse_disk:
                    break
                chunk.append(sparse_disk[pos_b])
            if not chunk:
                lp_read[0] = 0
                return 1
            ctypes.memmove(lp_buf, bytes(chunk), len(chunk))
            lp_read[0] = len(chunk)
            return 1

        c_write_dl = raw_write_proto(_c_write_file)
        c_write_mega = raw_write_proto(_c_write_file)
        c_read_dl = raw_read_proto(_c_read_file)
        # Reset argtypes to None so _pwrite_all / _pread_bytes MUST configure them dynamically!
        c_write_dl.argtypes = None  # type: ignore[assignment]
        c_write_mega.argtypes = None  # type: ignore[assignment]
        c_read_dl.argtypes = None  # type: ignore[assignment]

        fake_msvcrt = types.ModuleType("msvcrt")
        fake_msvcrt.get_osfhandle = lambda _fd: handle_64  # type: ignore[attr-defined]
        fake_k32_dl = types.SimpleNamespace(WriteFile=c_write_dl, ReadFile=c_read_dl, GetLastError=lambda: 0)
        fake_k32_mega = types.SimpleNamespace(WriteFile=c_write_mega, GetLastError=lambda: 0)

        # Payload intentionally embeds `\x00` NUL bytes in the middle and start!
        nul_payload = b"\x00AETHER-WIN64\x00\x00BINARY\x00PAYLOAD\xff\x00" * 60
        high_offset = (5 << 30) + 98765  # > 5 GiB offset (`OffsetHigh > 0`)!

        with (
            patch.dict(sys.modules, {"msvcrt": fake_msvcrt}),
            patch.object(dl_mod.os, "name", "nt"),
            patch.object(mega_mod.os, "name", "nt"),
            patch.object(dl_mod.ctypes, "windll", types.SimpleNamespace(kernel32=fake_k32_dl), create=True),
        ):
            n_w = _pwrite_all(99, nul_payload, high_offset)
            self.assertEqual(n_w, len(nul_payload))
            self.assertEqual(tuple(c_write_dl.argtypes), dl_mod._WIN_IO_ARGTYPES)
            self.assertEqual(c_write_dl.restype, ctypes.c_int)

            read_back = _pread_bytes(99, len(nul_payload) + 128, high_offset)
            self.assertEqual(read_back, nul_payload)
            self.assertEqual(tuple(c_read_dl.argtypes), dl_mod._WIN_IO_ARGTYPES)
            self.assertEqual(c_read_dl.restype, ctypes.c_int)

        sparse_disk.clear()
        with (
            patch.dict(sys.modules, {"msvcrt": fake_msvcrt}),
            patch.object(mega_mod.os, "name", "nt"),
            patch.object(mega_mod.ctypes, "windll", types.SimpleNamespace(kernel32=fake_k32_mega), create=True),
        ):
            n_wm = mega_mod._pwrite_all(77, nul_payload, high_offset)
            self.assertEqual(n_wm, len(nul_payload))
            self.assertEqual(tuple(c_write_mega.argtypes), mega_mod._WIN_IO_ARGTYPES)
            self.assertEqual(c_write_mega.restype, ctypes.c_int)
            reconstructed_mega = bytes(sparse_disk[high_offset + i] for i in range(len(nul_payload)))
            self.assertEqual(reconstructed_mega, nul_payload)

        self.assertTrue(all(h == handle_64 for h in observed_handles))
        self.assertIn(high_offset, observed_offsets)
        self.assertIn(high_offset + 517, observed_offsets)

    def test_win64_error_io_pending_997_resolved_via_get_overlapped_result(self) -> None:
        """When Windows `WriteFile` / `ReadFile` returns `FALSE` with `ERROR_IO_PENDING` (997) on an async/overlapped
        handle, `_pwrite_all` (downloader & mega_engine) and `_pread_bytes` wait via `GetOverlappedResult(..., bWait=1)`
        and loop partial completions cleanly."""
        handle_64 = 0x00000002C0FFEE11
        storage: dict[int, int] = {}
        pending_op: dict[str, Any] = {}
        last_err = [0]

        io_proto = ctypes.CFUNCTYPE(
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.POINTER(_WinOverlapped),
        )
        ov_res_proto = ctypes.CFUNCTYPE(
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.POINTER(_WinOverlapped),
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_int,
        )
        err_proto = ctypes.CFUNCTYPE(ctypes.c_uint32)

        def _async_write(h_file: int, lp_buf: int, n_len: int, _lp_w: Any, lp_ov: Any) -> int:
            self.assertEqual(h_file, handle_64)
            ov = lp_ov.contents
            off64 = (int(ov.OffsetHigh) << 32) | int(ov.Offset)
            step = min(int(n_len), 300)
            pending_op["kind"] = "write"
            pending_op["off"] = off64
            pending_op["data"] = ctypes.string_at(lp_buf, step)
            last_err[0] = 997  # ERROR_IO_PENDING
            return 0

        def _async_read(h_file: int, lp_buf: int, n_len: int, _lp_r: Any, lp_ov: Any) -> int:
            self.assertEqual(h_file, handle_64)
            ov = lp_ov.contents
            off64 = (int(ov.OffsetHigh) << 32) | int(ov.Offset)
            step = min(int(n_len), 250)
            pending_op["kind"] = "read"
            pending_op["off"] = off64
            pending_op["buf_ptr"] = lp_buf
            pending_op["step"] = step
            last_err[0] = 997  # ERROR_IO_PENDING
            return 0

        def _get_overlapped_result(h_file: int, _lp_ov: Any, lp_transferred: Any, b_wait: int) -> int:
            self.assertEqual(h_file, handle_64)
            self.assertEqual(b_wait, 1)
            last_err[0] = 0
            if pending_op.get("kind") == "write":
                off64 = pending_op["off"]
                data = pending_op["data"]
                for i, b in enumerate(data):
                    storage[off64 + i] = b
                lp_transferred[0] = len(data)
                return 1
            off64 = pending_op["off"]
            step = pending_op["step"]
            out = bytearray()
            for i in range(step):
                if (off64 + i) not in storage:
                    break
                out.append(storage[off64 + i])
            if not out:
                last_err[0] = 38  # ERROR_HANDLE_EOF
                return 0
            ctypes.memmove(pending_op["buf_ptr"], bytes(out), len(out))
            lp_transferred[0] = len(out)
            return 1

        c_aw_dl = io_proto(_async_write)
        c_aw_mega = io_proto(_async_write)
        c_ar_dl = io_proto(_async_read)
        c_gov_dl = ov_res_proto(_get_overlapped_result)
        c_gov_mega = ov_res_proto(_get_overlapped_result)
        c_err = err_proto(lambda: last_err[0])
        for fn in (c_aw_dl, c_aw_mega, c_ar_dl, c_gov_dl, c_gov_mega, c_err):
            fn.argtypes = None  # type: ignore[assignment]

        fake_msvcrt = types.ModuleType("msvcrt")
        fake_msvcrt.get_osfhandle = lambda _fd: handle_64  # type: ignore[attr-defined]
        k32_dl = types.SimpleNamespace(
            WriteFile=c_aw_dl,
            ReadFile=c_ar_dl,
            GetOverlappedResult=c_gov_dl,
            GetLastError=c_err,
        )
        k32_mega = types.SimpleNamespace(
            WriteFile=c_aw_mega,
            GetOverlappedResult=c_gov_mega,
            GetLastError=c_err,
        )

        blob = os.urandom(900)
        base_off = (6 << 30) + 4096

        with (
            patch.dict(sys.modules, {"msvcrt": fake_msvcrt}),
            patch.object(dl_mod.os, "name", "nt"),
            patch.object(dl_mod.ctypes, "windll", types.SimpleNamespace(kernel32=k32_dl), create=True),
        ):
            self.assertEqual(_pwrite_all(12, blob, base_off), len(blob))
            self.assertEqual(_pread_bytes(12, len(blob) + 50, base_off), blob)

        storage.clear()
        with (
            patch.dict(sys.modules, {"msvcrt": fake_msvcrt}),
            patch.object(mega_mod.os, "name", "nt"),
            patch.object(mega_mod.ctypes, "windll", types.SimpleNamespace(kernel32=k32_mega), create=True),
        ):
            self.assertEqual(mega_mod._pwrite_all(12, blob, base_off), len(blob))
            self.assertEqual(bytes(storage[base_off + i] for i in range(len(blob))), blob)


class WindowsPathsSocketsAndEngineHardeningTests(unittest.TestCase):
    """Windows paths in `yt-dlp`, archive extractors, BitTorrent RPCs, port picking, and owned utilities."""

    def test_pick_free_port_and_relay_tcp_server_use_exclusiveaddruse_without_reuseaddr_on_windows(self) -> None:
        """On Windows, `SO_REUSEADDR` allows stealing an already-bound port; `_pick_free_port` and
        `_RelayTCPServer` MUST NOT set `SO_REUSEADDR` on Windows and MUST set `SO_EXCLUSIVEADDRUSE`."""
        self.assertIs(te_mod._pick_free_port, te_mod._free_port)

        sock_opts_seen: list[tuple[int, int, int]] = []
        fake_excl = -5  # distinct sentinel value for SO_EXCLUSIVEADDRUSE on POSIX test runner
        real_socket_cls = socket.socket

        class _RecordingSocket(real_socket_cls):
            def setsockopt(self, level: int, optname: int, value: Any, *extra: Any) -> None:
                sock_opts_seen.append((level, optname, int(value)))
                if optname == fake_excl:
                    return
                super().setsockopt(level, optname, value, *extra)

        with (
            patch.object(te_mod.os, "name", "nt"),
            patch.object(te_mod.socket, "socket", _RecordingSocket),
            patch.object(te_mod.socket, "SO_EXCLUSIVEADDRUSE", fake_excl, create=True),
        ):
            te_mod._RECENT_RPC_PORTS.clear()
            p1 = te_mod._pick_free_port()
            p2 = te_mod._pick_free_port()
            self.assertGreater(p1, 0)
            self.assertGreater(p2, 0)
            self.assertNotEqual(p1, p2)

        self.assertIn((socket.SOL_SOCKET, fake_excl, 1), sock_opts_seen)
        for lvl, opt, _val in sock_opts_seen:
            self.assertFalse(
                lvl == socket.SOL_SOCKET and opt == socket.SO_REUSEADDR,
                "_pick_free_port MUST NEVER set SO_REUSEADDR on Windows!",
            )

        # Verify _RelayTCPServer.server_bind enforces allow_reuse_address=False and SO_EXCLUSIVEADDRUSE=1 on Windows
        relay_opts: list[tuple[int, int, int]] = []

        class _RecordingRelaySocket(real_socket_cls):
            def setsockopt(self, level: int, optname: int, value: Any, *extra: Any) -> None:
                relay_opts.append((level, optname, int(value)))
                if optname == fake_excl:
                    return
                super().setsockopt(level, optname, value, *extra)

        with (
            patch.object(pm_mod.os, "name", "nt"),
            patch.object(pm_mod.socket, "socket", _RecordingRelaySocket),
            patch.object(pm_mod.socket, "SO_EXCLUSIVEADDRUSE", fake_excl, create=True),
        ):
            srv = _RelayTCPServer(("127.0.0.1", 0), http.server.BaseHTTPRequestHandler, bind_and_activate=False)
            try:
                srv.server_bind()
                self.assertFalse(srv.allow_reuse_address)
                self.assertIn((socket.SOL_SOCKET, fake_excl, 1), relay_opts)
                self.assertFalse(any(opt == socket.SO_REUSEADDR for _lvl, opt, _v in relay_opts))
            finally:
                srv.server_close()

    def test_ytdlp_windows_outtmpl_escapes_percent_in_drive_dir_and_preserves_ext_placeholder(self) -> None:
        """`_download_ytdlp` on Windows must format `outtmpl` with clean backslashes (stripping `\\\\?\\`),
        escape `%` in `save_dir` and `stem` as `%%`, and leave `%(ext)s` intact."""
        captured_opts: dict[str, Any] = {}
        ydl_finished = [False]

        class _InspectingYDL:
            def __init__(self, opts: dict[str, Any]) -> None:
                captured_opts.update(opts)

            def __enter__(self) -> "_InspectingYDL":
                return self

            def __exit__(self, *args: object) -> None:
                return None

            def extract_info(self, url: str, download: bool = True) -> dict[str, Any]:
                ydl_finished[0] = True
                return {"id": "vid1"}

            def prepare_filename(self, info: dict[str, Any]) -> str:
                return r"C:\Users\100%User\Downloads\Video%Dir\Lecture 50% Final.mp4"

        fake_ytdlp = types.SimpleNamespace(YoutubeDL=_InspectingYDL)
        with managed_download_manager() as (tmp, _db, _cfg, mgr):
            win_dir = r"\\?\C:\Users\100%User\Downloads/Video%Dir"
            it = DownloadItem(
                url="https://youtube.com/watch?v=winpath1",
                filename="Lecture 50% Final.mp4",
                save_dir=win_dir,
                engine="ytdlp",
            )
            with mgr._lock:
                mgr._items[it.id] = it

            with (
                patch.object(dl_mod.os, "name", "nt"),
                patch.object(dl_mod.sys, "platform", "win32"),
                patch("aether_dl.downloader.yt_dlp", fake_ytdlp),
                patch("aether_dl.downloader.detect_js_runtimes", return_value={}),
                patch("aether_dl.downloader.has_ffmpeg", return_value=False),
                patch("aether_dl.downloader.ydl_cookie_opts", return_value={}),
                patch.object(Path, "mkdir", lambda *a, **kw: None),
                patch.object(
                    Path,
                    "exists",
                    lambda self_p: ydl_finished[0] and str(self_p).endswith("Lecture 50% Final.mp4"),
                ),
                patch.object(Path, "glob", lambda *a, **kw: []),
            ):
                mgr._download_ytdlp(it.id, threading.Event(), threading.Event())

        self.assertEqual(
            captured_opts.get("outtmpl"),
            r"C:\Users\100%%User\Downloads\Video%%Dir\Lecture 50%% Final.%(ext)s",
        )

    def test_bittorrent_rpc_windows_save_dir_normalization_and_file_uri_torrent_loading(self) -> None:
        """Aria2RpcManager, TransmissionRpcManager, QBittorrentRpcManager, and `_resolve_local_torrent_path`
        must normalize Windows drive/extended-length `save_dir` paths and `file:///C:/...` `.torrent` URIs."""
        with patch.object(te_mod.os, "name", "nt"):
            norm = te_mod._normalize_daemon_save_dir(r"\\?\C:\Users\Alice\Downloads\sub\..\Torrents/")
            self.assertEqual(norm, r"C:\Users\Alice\Downloads\Torrents")
            norm_unc = te_mod._normalize_daemon_save_dir(r"\\?\UNC\nas01\media\Torrents/")
            self.assertEqual(norm_unc, r"\\nas01\media\Torrents")

            # Verify Aria2, Transmission, and qBittorrent RPC payloads pass normalized Windows save_dir
            aria_mgr = te_mod.Aria2RpcManager()
            with patch.object(aria_mgr, "_call", return_value="gid-win-1") as aria_call:
                gid_a = aria_mgr.add_magnet(
                    "magnet:?xt=urn:btih:" + ("a" * 40),
                    r"\\?\C:/Users/Alice/Downloads/",
                )
                self.assertEqual(gid_a, "gid-win-1")
                aria_opts = aria_call.call_args[0][1][1]
                self.assertEqual(aria_opts["dir"], r"C:\Users\Alice\Downloads")

            tr_mgr = te_mod.TransmissionRpcManager()
            with patch.object(
                tr_mgr,
                "_rpc_call",
                return_value={"torrent-added": {"hashString": "b" * 40, "id": 1}},
            ) as tr_call:
                gid_t = tr_mgr.add_magnet(
                    "magnet:?xt=urn:btih:" + ("b" * 40),
                    r"\\?\C:/Users/Alice/Downloads/",
                )
                self.assertEqual(gid_t, "b" * 40)
                self.assertEqual(tr_call.call_args[0][1]["download-dir"], r"C:\Users\Alice\Downloads")

            qb_mgr = te_mod.QBittorrentRpcManager()
            qb_client = MagicMock()
            qb_resp = MagicMock(status_code=200, text="Ok.")
            qb_client.post.return_value = qb_resp
            qb_ctx = MagicMock()
            qb_ctx.__enter__.return_value = qb_client
            qb_ctx.__exit__.return_value = None
            with (
                patch.object(qb_mgr, "_rpc_client", return_value=qb_ctx),
                patch.object(qb_mgr, "unpause"),
            ):
                gid_q = qb_mgr.add_magnet(
                    "magnet:?xt=urn:btih:" + ("c" * 40),
                    r"\\?\C:/Users/Alice/Downloads/",
                )
                self.assertEqual(gid_q, "c" * 40)
                self.assertEqual(qb_client.post.call_args[1]["data"]["savepath"], r"C:\Users\Alice\Downloads")

            # Verify Windows file:// URI parsing (`file:///C:/...`, `file:///c|/...`, `file://C:/...`, UNC)
            self.assertEqual(
                str(te_mod._resolve_local_torrent_path("file:///C:/Users/Alice/My%20Iso.torrent")),
                r"C:\Users\Alice\My Iso.torrent",
            )
            self.assertEqual(
                str(te_mod._resolve_local_torrent_path("file:///d|/Torrents/arch.torrent")),
                r"d:\Torrents\arch.torrent",
            )
            self.assertEqual(
                str(te_mod._resolve_local_torrent_path("file://nas01/public/linux.torrent")),
                r"\\nas01\public\linux.torrent",
            )

        # Real on-disk `file://` `.torrent` analysis & base64 loading
        with tempfile.TemporaryDirectory() as tmp:
            tor_file = Path(tmp) / "Ubuntu Space Test.torrent"
            tor_bytes = _bencode(
                {
                    "announce": "http://tracker.example.com:6969/announce",
                    "info": {
                        "name": "ubuntu-26.04.iso",
                        "piece length": 262144,
                        "pieces": b"\x11" * 20,
                        "length": 1048576,
                    },
                }
            )
            tor_file.write_bytes(tor_bytes)
            file_uri = tor_file.resolve().as_uri()
            grabbed = te_mod.analyze_torrent_source(file_uri)
            self.assertGreaterEqual(len(grabbed), 1)
            self.assertEqual(grabbed[0].filename, "ubuntu-26.04.iso")
            self.assertEqual(grabbed[0].size_bytes, 1048576)
            b64 = te_mod.load_torrent_b64_from_resolved(grabbed[0].resolved_url)
            self.assertIsNotNone(b64)
            assert b64 is not None
            self.assertEqual(base64.b64decode(b64), tor_bytes)

    def test_archive_stem_zip_ads_traversal_and_owned_module_windows_hardening(self) -> None:
        """Verify `_archive_stem`, `_norm_cli_path`, `_safe_extract_zip` NTFS ADS block, `sanitize_filename`,
        `extract_urls`, `parse_proxy_line`, `host_key_from_url`, `Database` corrupt-init close, and `default_download_dir`."""
        # 1. _archive_stem neutralizes Win32 reserved device names, trailing dots/spaces, and traversal stems
        self.assertEqual(_archive_stem(Path("CON.zip")), "_CON")
        self.assertEqual(_archive_stem(Path("NUL.tar.gz")), "_NUL")
        self.assertNotIn(".", _archive_stem(Path("..zip")))
        self.assertFalse(_archive_stem(Path("bad_trailing . .7z")).endswith((" ", ".")))

        with patch.object(dl_mod.os, "name", "nt"):
            self.assertEqual(_norm_cli_path(r"\\?\C:\Downloads\pack.7z"), r"C:\Downloads\pack.7z")

        # 2. _safe_extract_zip rejects NTFS Alternate Data Stream (`:`) on Windows and `..` traversal everywhere
        with tempfile.TemporaryDirectory() as tmp:
            bad_zip = Path(tmp) / "ads.zip"
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                zf.writestr("safe.txt", b"ok")
                zf.writestr("safe.txt:Zone.Identifier", b"[ZoneTransfer]\r\nZoneId=3")
            bad_zip.write_bytes(buf.getvalue())
            out_dir = Path(tmp) / "extracted"
            out_dir.mkdir()
            with patch.object(dl_mod.sys, "platform", "win32"):
                with self.assertRaises(ValueError):
                    _safe_extract_zip(bad_zip, out_dir)

            trav_zip = Path(tmp) / "trav.zip"
            buf2 = io.BytesIO()
            with zipfile.ZipFile(buf2, "w") as zf2:
                zf2.writestr("../escape.txt", b"bad")
            trav_zip.write_bytes(buf2.getvalue())
            with self.assertRaises(ValueError):
                _safe_extract_zip(trav_zip, out_dir)

        # 3. net_utils: Win32 CONIN$, CONOUT$, superscript COM²/LPT³, drive-letter filenames, and extract_urls
        self.assertEqual(sanitize_filename("CONIN$.txt"), "_CONIN$.txt")
        self.assertEqual(sanitize_filename("CONOUT$"), "_CONOUT$")
        self.assertEqual(sanitize_filename("COM\u00b2.log"), "_COM\u00b2.log")
        self.assertEqual(sanitize_filename(r"C:\Users\Alice\Downloads\setup.exe"), "setup.exe")
        self.assertEqual(filename_from_url("file:///C:/Users/Alice/Downloads/Release%202026.zip"), "Release 2026.zip")
        self.assertEqual(extract_urls(r"Saved to C:\Users\Alice\file.zip and https://example.com/a.bin"), ["https://example.com/a.bin"])

        # 4. proxy_manager & quotas: backslash host rejection and malformed IPv6 bracket resilience
        self.assertIsNone(parse_proxy_line(r"C:\Windows\System32:8080"))
        self.assertIsNone(parse_proxy_line("bad/host:8080"))
        self.assertEqual(host_key_from_url("http://[malformed-ipv6/file.bin"), "")

        self.assertFalse(ProxyManager._matches_hosts_filter("example.com", "", "http://[invalid-bracket/x"))

        with tempfile.TemporaryDirectory() as tmp:

            # 5. Database corrupt file closes sqlite connection cleanly and _recover_interrupted blocks path separators
            corrupt_path = Path(tmp) / "corrupt.db"
            corrupt_path.write_bytes(b"NOT-A-VALID-SQLITE-HEADER" * 20)
            with self.assertRaises(Exception):
                Database(corrupt_path)

            clean_db_path = Path(tmp) / "recover.db"
            db2 = Database(clean_db_path)
            try:
                outside = Path(tmp) / "outside_secret.bin"
                outside.write_bytes(b"X" * 128)
                sub_save = Path(tmp) / "downloads"
                sub_save.mkdir()
                trav_item = DownloadItem(
                    url="https://example.com/x.bin",
                    filename="../outside_secret.bin",
                    save_dir=str(sub_save),
                    total_bytes=128,
                    status="downloading",
                )
                db2.upsert_download(trav_item)
            finally:
                db2.close()

            db3 = Database(clean_db_path)
            try:
                rec = next(x for x in db3.get_all_downloads() if x.id == trav_item.id)
                self.assertEqual(rec.status, "paused", "Traversal filename MUST NOT mark parent-dir file as completed!")
                self.assertNotEqual(rec.status, "completed")
            finally:
                db3.close()

        # 6. models.default_download_dir survives OSError on offline mapped Windows Downloads folder
        with tempfile.TemporaryDirectory() as tmp:
            fallback_home = Path(tmp) / "home"
            fallback_home.mkdir()
            with (
                patch("aether_dl.platform_utils.xdg_download_dir", side_effect=OSError(13, "Offline network drive")),
                patch.object(Path, "home", return_value=fallback_home),
            ):
                resolved_dl = models_mod.default_download_dir()
                self.assertEqual(resolved_dl, str(fallback_home))

    def test_torrent_32mib_cap_bounded_local_reads_and_daemon_safe_rmtree_win_locks(self) -> None:
        """Verify `MAX_MAGNET_TORRENT_BYTES` is 32 MiB (allowing 12 MiB `.torrent` files while rejecting >32 MiB
        local `.torrent` files in `analyze_torrent_source` & `load_torrent_b64_from_resolved` before unbounded reads),
        and verify `_safe_rmtree` clears read-only files + retries transient Windows `PermissionError` locks on daemon
        temp directories (`QBittorrentRpcManager` / `TransmissionRpcManager`)."""
        import shutil
        import stat

        self.assertEqual(te_mod.MAX_MAGNET_TORRENT_BYTES, 32 * 1024 * 1024)

        with tempfile.TemporaryDirectory() as tmp:
            # 1. Valid 12 MiB .torrent (> old 10 MiB cap, <= 32 MiB cap) parses & loads cleanly
            pieces_12m = b"\x22" * (12 * 1024 * 1024)
            tor_12m_bytes = _bencode(
                {
                    "announce": "http://tracker.example.com:6969/announce",
                    "info": {
                        "name": "huge-dataset.tar",
                        "piece length": 262144,
                        "pieces": pieces_12m,
                        "length": (len(pieces_12m) // 20) * 262144,
                    },
                }
            )
            self.assertGreater(len(tor_12m_bytes), 10 * 1024 * 1024)
            self.assertLess(len(tor_12m_bytes), 32 * 1024 * 1024)
            tor_12m_path = Path(tmp) / "valid_12m.torrent"
            tor_12m_path.write_bytes(tor_12m_bytes)

            items_12m = te_mod.analyze_torrent_source(str(tor_12m_path))
            self.assertEqual(len(items_12m), 1)
            self.assertEqual(items_12m[0].filename, "huge-dataset.tar")

            stored_uri = f"torrent-file://{tor_12m_path}"
            b64_12m = te_mod.load_torrent_b64_from_resolved(stored_uri)
            self.assertEqual(len(base64.b64decode(b64_12m)), len(tor_12m_bytes))

            # 2. Oversized >32 MiB sparse local .torrent file is rejected via st_size BEFORE reading!
            oversized_path = Path(tmp) / "oversized_33m.torrent"
            with open(oversized_path, "wb") as fp:
                fp.truncate(32 * 1024 * 1024 + 1)

            with patch("builtins.open", side_effect=AssertionError("Must check st_size before opening >32 MiB torrent")):
                with self.assertRaises(ValueError):
                    te_mod.analyze_torrent_source(str(oversized_path))
                self.assertEqual(te_mod.load_torrent_b64_from_resolved(f"torrent-file://{oversized_path}"), "")

            # Direct raw_bytes > 32 MiB and oversized torrent-b64:// URI are also rejected
            with self.assertRaises(ValueError):
                te_mod.analyze_torrent_source("big.torrent", raw_bytes=b"d" * (32 * 1024 * 1024 + 1))
            huge_b64 = "A" * (te_mod._MAX_TORRENT_B64_CHARS + 10)
            self.assertEqual(te_mod.load_torrent_b64_from_resolved(f"torrent-b64://{huge_b64}"), "")

            # 3. _safe_rmtree clears read-only attributes AND retries transient Windows PermissionError locks
            ro_dir = Path(tmp) / "qb-temp-readonly"
            (ro_dir / "qBittorrent" / "config").mkdir(parents=True)
            ro_file = ro_dir / "qBittorrent" / "config" / "qBittorrent.ini"
            ro_file.write_text("[Preferences]\n", encoding="utf-8")
            os.chmod(ro_file, stat.S_IREAD)
            te_mod._safe_rmtree(ro_dir)
            self.assertFalse(ro_dir.exists())

            qb_mgr = te_mod.QBittorrentRpcManager()
            tr_mgr = te_mod.TransmissionRpcManager()
            try:
                qb_tmp = Path(tmp) / "aether-qb-locked"
                qb_tmp.mkdir()
                (qb_tmp / "lockfile").write_bytes(b"locked")
                qb_mgr._tmp_dir = str(qb_tmp)

                real_rmtree = shutil.rmtree
                attempts = [0]

                def _flaky_win_rmtree(target_p: Any, *a: Any, **kw: Any) -> None:
                    attempts[0] += 1
                    if attempts[0] <= 2:
                        raise PermissionError(13, "WinError 32: file in use by exiting qbittorrent.exe")
                    real_rmtree(target_p, *a, **kw)

                with patch.object(te_mod.shutil, "rmtree", side_effect=_flaky_win_rmtree):
                    qb_mgr.shutdown()
                self.assertEqual(attempts[0], 3)
                self.assertFalse(qb_tmp.exists())
                self.assertEqual(qb_mgr._tmp_dir, "")
            finally:
                qb_mgr.shutdown()
                tr_mgr.shutdown()


if __name__ == "__main__":
    unittest.main()
