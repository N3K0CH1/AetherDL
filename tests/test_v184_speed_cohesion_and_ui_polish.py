# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""v1.8.4 regression tests: download speed & throughput optimizations, always-proxy fail-closed
cohesion, archive extraction hardening, capture lifecycle races, and Liquid Glass UI/UX upgrades."""

from __future__ import annotations

import errno
import json
import re
import socket
import ssl
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

try:
    import gi

    gi.require_version("JavaScriptCore", "6.0")
    from gi.repository import JavaScriptCore as JSC
except Exception:
    JSC = None

from aether_dl import archives as arch_mod
from aether_dl import bridge as bridge_mod
from aether_dl import link_analyzer as la_mod
from aether_dl import net_utils as nu_mod
from aether_dl.capture.chromium_manager import ChromiumCaptureManager, _CaptureLaunchCancelled
from aether_dl.capture.session_manager import CaptureSessionManager
from aether_dl.database import Database
from aether_dl.downloader import DownloadManager
from aether_dl.engine import hooks as engine_hooks
from aether_dl.engine.chunk_coordinator import ChunkPoolCoordinator
from aether_dl.fs_io import _InsufficientDiskSpaceError
from aether_dl.models import AppSettings, DownloadItem, GrabbedItem
from aether_dl.proxy_manager import ProxyManager
from aether_dl.quotas import QuotaTracker

REPO_ROOT = Path(__file__).resolve().parent.parent


def _eval_jsc_json(ctx: Any, code: str) -> Any:
    val = ctx.evaluate(code, -1)
    exc = ctx.get_exception()
    if exc is not None:
        raise AssertionError(f"JSC exception: {exc.to_string()}")
    return json.loads(val.to_string())


class TestV184SpeedAndEngineHardening(unittest.TestCase):
    """TLS/DNS fast backend, zero-copy flush ENOSPC safety, stalled straggler rescue & AIMD."""

    def test_thread_safe_ssl_context_instantiates_caches_alpn_and_populates_shared_cache(self) -> None:
        ctx = nu_mod._ThreadSafeSSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.assertIsInstance(ctx, ssl.SSLContext)
        if hasattr(ssl, "OP_NO_COMPRESSION"):
            self.assertTrue(bool(ctx.options & ssl.OP_NO_COMPRESSION))
        # Concurrent set_alpn_protocols across worker threads must not raise or race
        errors: list[Exception] = []

        def _worker() -> None:
            try:
                for _ in range(25):
                    ctx.set_alpn_protocols(["http/1.1"])
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=_worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])

        nu_mod._SHARED_SSL_CTX.clear()
        shared_h1 = nu_mod._default_ssl_context(http2=False)
        self.assertIsInstance(shared_h1, nu_mod._ThreadSafeSSLContext)
        self.assertIs(shared_h1, nu_mod._default_ssl_context(http2=False))

    def test_fast_sync_backend_dns_cache_pre_connect_opts_and_tls_session_eviction(self) -> None:
        nu_mod.clear_network_caches()
        fake_infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
        with patch.object(socket, "getaddrinfo", return_value=fake_infos) as mock_gai:
            res1 = nu_mod._dns_cache_lookup("speed.example.test", 443, socket.AF_INET)
            res2 = nu_mod._dns_cache_lookup("speed.example.test", 443, socket.AF_INET)
            self.assertEqual(res1, fake_infos)
            self.assertEqual(res2, fake_infos)
            self.assertEqual(mock_gai.call_count, 1)

        # Pre-connect socket options must be applied BEFORE connect() for RFC 7323 window scaling
        call_order: list[str] = []

        class _OrderSock:
            def setsockopt(self, lvl: int, opt: int, val: int) -> None:
                call_order.append(f"setsockopt:{opt}")

            def settimeout(self, t: float | None) -> None:
                call_order.append("settimeout")

            def connect(self, sa: Any) -> None:
                call_order.append("connect")

            def close(self) -> None:
                pass

        with (
            patch.object(socket, "getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 8080))]),
            patch.object(socket, "socket", return_value=_OrderSock()),
        ):
            stream = nu_mod._FAST_SYNC_BACKEND.connect_tcp(
                "127.0.0.1",
                8080,
                timeout=3.0,
                socket_options=[(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)],
            )
            self.assertIsNotNone(stream)
            self.assertIn("connect", call_order)
            self.assertLess(call_order.index(f"setsockopt:{socket.SO_KEEPALIVE}"), call_order.index("connect"))
            self.assertLess(call_order.index(f"setsockopt:{socket.TCP_NODELAY}"), call_order.index("connect"))

        # TLS session cache uses WeakKeyDictionary & evicts + retries once on ValueError
        ssl_ctx = nu_mod._ThreadSafeSSLContext(ssl.PROTOCOL_TLS_CLIENT)
        nu_mod._tls_session_put("cdn.example.test", 443, ssl_ctx, object())
        self.assertIsNotNone(nu_mod._tls_session_get("cdn.example.test", 443, ssl_ctx))
        wrap_calls: list[dict[str, Any]] = []
        fake_tls_sock = MagicMock()
        fake_tls_sock.session = object()

        def _fake_wrap(sock_obj: Any, **kw: Any) -> Any:
            wrap_calls.append(dict(kw))
            if "session" in kw:
                raise ValueError("incompatible TLS session")
            return fake_tls_sock

        raw_sock = MagicMock()
        raw_sock.settimeout = MagicMock()
        fs = nu_mod._FastSyncStream(raw_sock, peer_port=443)
        with patch.object(ssl_ctx, "wrap_socket", side_effect=_fake_wrap):
            upgraded = fs.start_tls(ssl_ctx, server_hostname="cdn.example.test", timeout=5.0)
        self.assertEqual(len(wrap_calls), 2)
        self.assertIn("session", wrap_calls[0])
        self.assertNotIn("session", wrap_calls[1])
        self.assertIs(upgraded._sock, fake_tls_sock)
        self.assertIs(nu_mod._tls_session_get("cdn.example.test", 443, ssl_ctx), fake_tls_sock.session)

    def test_coordinator_zero_copy_enospc_clears_wbuf_and_stalled_straggler_rescue_triggers_via_hooks(self) -> None:
        chunks = [
            {"id": 0, "start": 0, "end": 1024 * 1024 - 1, "current": 0},
            {"id": 1, "start": 1024 * 1024, "end": 2 * 1024 * 1024 - 1, "current": 1024 * 1024},
        ]
        coord = ChunkPoolCoordinator(chunks, initial_workers=[0, 1])

        # ENOSPC during pwrite must clear wbuf, clear in_flight_end, and raise _InsufficientDiskSpaceError
        wbuf = bytearray(b"A" * 4096)
        with patch("aether_dl.downloader._pwrite_all", side_effect=OSError(errno.ENOSPC, "No space left")):
            with self.assertRaises(_InsufficientDiskSpaceError):
                coord.flush_coalesced_buffer(999, 0, 0, wbuf, io_fallback_lock=threading.Lock())
        self.assertEqual(len(wbuf), 0)
        self.assertNotIn(0, coord.in_flight_end)

        # Stalled straggler rescue (< 2 MiB normal threshold, >= 512 KiB stalled >= 2.5s) MUST run via engine_hooks._try_bisect_straggler
        chunks_s = [{"id": 0, "start": 0, "end": 900 * 1024 - 1, "current": 0}]
        coord_s = ChunkPoolCoordinator(chunks_s, initial_workers=[0, 1])
        with coord_s.lock:
            coord_s.claimed_chunks[0] = 0
            coord_s.chunk_last_byte_ts[0] = time.monotonic() - 4.0
            new_cid = coord_s.bisect_largest_locked(bisect_fn=engine_hooks._try_bisect_straggler)
        self.assertEqual(new_cid, 1)
        self.assertEqual(len(chunks_s), 2)
        self.assertEqual(chunks_s[0]["end"] + 1, chunks_s[1]["start"])

    def test_aimd_host_cap_preserves_fresh_stepdown_and_relaxes_older_cap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Database(Path(td) / "t.db")
            dm = DownloadManager(db, AppSettings(download_dir=td, notifications=False))
            try:
                dm._record_runtime_host_cap(("cdn.step.test",), 2)
                # Fresh cap from same transfer must NOT be immediately relaxed
                dm._record_runtime_host_clean(("cdn.step.test",))
                self.assertEqual(dm._get_runtime_host_cap(("cdn.step.test",)), 2)

                # Once >= 15s have elapsed, a clean transfer relaxes cap by +2 via AIMD
                dm._host_cap_set_at["cdn.step.test"] = time.monotonic() - 20.0
                dm._record_runtime_host_clean(("cdn.step.test",))
                self.assertEqual(dm._get_runtime_host_cap(("cdn.step.test",)), 4)
            finally:
                dm.shutdown()
                db.close()


class TestV184PrivacyCohesionArchivesAndCapture(unittest.TestCase):
    """Always-Proxy fail-closed enforcement, dual-stack resume, live proxy callback, archives & capture races."""

    def test_always_proxy_fail_closed_for_debrid_only_ftp_and_magnet_cache(self) -> None:
        # 1. debrid_only=True calls is_debrid_supported_host(url, provider, key) in right arg order and NEVER scrapes target
        seen_sup_args: list[tuple[Any, ...]] = []
        fake_deb = GrabbedItem(
            url="https://rapidgator.net/file/abc/demo.zip",
            resolved_url="https://cdn.real-debrid.com/d/demo.zip",
            filename="demo.zip",
            package_name="Debrid (Real-Debrid)",
            engine="http",
            speed_tier="debrid",
            status="ready",
        )
        with (
            patch.object(la_mod, "is_debrid_only_host", return_value=False),
            patch.object(la_mod, "is_file_host", return_value=False),
            patch.object(la_mod, "is_debrid_supported_host", side_effect=lambda *a, **kw: (seen_sup_args.append(a), True)[1]),
            patch.object(la_mod, "unrestrict_link", return_value=fake_deb),
            patch.object(la_mod, "probe_http", side_effect=AssertionError("real-IP probe must not run")),
        ):
            items = la_mod.analyze_url(
                "https://custom-host.example/file/abc",
                debrid_provider="realdebrid",
                debrid_api_key="tok123",
                debrid_only=True,
            )
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0].speed_tier, "debrid")
            self.assertEqual(seen_sup_args[0][:3], ("https://custom-host.example/file/abc", "realdebrid", "tok123"))

        # 2. allow_direct_ftp=False blocks BOTH direct ftp:// and redirect-unwrapped ftp:// without touching ftplib
        with patch.object(la_mod, "_analyze_ftp", side_effect=AssertionError("direct FTP must not run")):
            res_direct = la_mod.analyze_url("ftp://files.example.org/pub/a.iso", allow_direct_ftp=False)
            self.assertEqual(res_direct[0].status, "error")
            self.assertIn("Always-Proxy", res_direct[0].error)
        with (
            patch.object(la_mod, "unwrap_redirect_chain", return_value=("ftp://files.example.org/pub/b.iso", False)),
            patch.object(la_mod, "_analyze_ftp", side_effect=AssertionError("unwrapped FTP must not run")),
        ):
            res_unwrapped = la_mod.analyze_url("https://short.example/go", allow_direct_ftp=False)
            self.assertEqual(res_unwrapped[0].status, "error")
            self.assertIn("Always-Proxy", res_unwrapped[0].error)

        # 3. Bridge under always_proxy with 0 proxies passes allow_magnet_cache=False (zero itorrents.org call)
        with tempfile.TemporaryDirectory() as td:
            db = Database(Path(td) / "t.db")
            cfg = AppSettings(download_dir=td, proxy_mode="always_proxy", notifications=False)
            dm = DownloadManager(db, cfg)
            br = bridge_mod.Bridge(MagicMock(), db, dm, cfg)
            try:
                with patch("aether_dl.torrents.bencode.fetch_magnet_torrent_bytes", side_effect=AssertionError("magnet cache leak!")):
                    br.grab_links_from_text("magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=CleanISO")
                    deadline = time.monotonic() + 3.0
                    while time.monotonic() < deadline:
                        with br._grab_lock:
                            if br._analyzing_count == 0 and br._grabbed:
                                break
                        time.sleep(0.02)
                    with br._grab_lock:
                        self.assertEqual(len(br._grabbed), 1)
                        self.assertEqual(br._grabbed[0].status, "ready")
                        self.assertEqual(br._grabbed[0].filename, "CleanISO")
            finally:
                br.shutdown()
                dm.shutdown()
                db.close()

    def test_dual_stack_quota_resume_and_proxy_change_callback_outside_lock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Database(Path(td) / "t.db")
            cfg = AppSettings(download_dir=td, proxy_mode="off", dual_stack_failover=True, notifications=False)
            dm = DownloadManager(db, cfg)
            try:
                # Dual-stack direct_ipv4 + direct_ipv6 cooldowns surface in quota snapshot and clear cleanly on resume()
                dm.quotas.set_cooldown("mega", 1800, "v4 limit", route_id="direct_ipv4")
                dm.quotas.set_cooldown("mega", 1800, "v6 limit", route_id="direct_ipv6")
                snap = dm.quotas.get_snapshot()
                mega_row = next(h for h in snap["hosts"] if h["host"] == "mega")
                self.assertEqual(sorted(mega_row["direct_families_cooling"]), ["direct_ipv4", "direct_ipv6"])

                it = DownloadItem(
                    id="dl-ds-1",
                    url="https://mega.nz/file/abc#key",
                    filename="archive.bin",
                    save_dir=td,
                    engine="mega",
                    host_key="mega",
                    route_id="direct",
                    status="paused",
                    quota_reset_at=time.time() + 1800,
                )
                with dm._lock:
                    dm._items[it.id] = it
                    dm.db.upsert_download(it)
                dm.resume(it.id)
                self.assertEqual(dm.quotas.get_active_cooldown("mega", "direct_ipv4"), 0.0)
                self.assertEqual(dm.quotas.get_active_cooldown("mega", "direct_ipv6"), 0.0)

                # ProxyManager on_change callback MUST execute after releasing self._lock (re-entrant safe)
                pm = ProxyManager(db, QuotaTracker(db))
                added = pm.add_proxies("http://127.0.0.1:8888")
                pid = added[0]["id"]
                cb_reentered: list[int] = []

                def _on_change() -> None:
                    # Calling list_proxies() acquires pm._lock; would deadlock if callback ran under non-reentrant lock
                    cb_reentered.append(len(pm.list_proxies()))

                pm.set_on_change(_on_change)
                pm.report_route_failure(pid, "connect timeout")
                pm.update_proxy(pid, {"enabled": True})
                self.assertGreaterEqual(len(cb_reentered), 2)
                pm.shutdown()
            finally:
                dm.shutdown()
                db.close()

    def test_archive_winzip_split_symlink_rejection_and_nested_unwrap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            outside = root / "outside_dir"
            outside.mkdir()
            (outside / "secret.txt").write_text("keep", encoding="utf-8")

            # 1. Symlink at final_dest_dir (pointing outside) must NEVER be followed into outside_dir
            outer_zip = root / "bundle.zip"
            inner_zip = root / "inner.zip"
            with zipfile.ZipFile(inner_zip, "w") as zf:
                zf.writestr("hello.txt", "nested-ok")
            with zipfile.ZipFile(outer_zip, "w") as zf:
                zf.write(inner_zip, arcname="inner.zip")
            inner_zip.unlink()

            dest_link = root / "bundle"
            can_symlink = True
            try:
                dest_link.symlink_to(outside, target_is_directory=True)
            except (OSError, NotImplementedError):
                can_symlink = False

            out_dir = arch_mod.extract_archive(outer_zip)
            self.assertIsNotNone(out_dir)
            assert out_dir is not None
            if can_symlink:
                self.assertNotEqual(out_dir.resolve(), outside.resolve())
                self.assertFalse((outside / "inner.zip").exists())
            # Nested inner.zip was automatically unwrapped inside out_dir/inner/hello.txt
            self.assertEqual((out_dir / "inner" / "hello.txt").read_text(encoding="utf-8"), "nested-ok")

            # 2. _merge_staged_tree strips nested symlinks inside newly moved subdirectories
            if can_symlink:
                stage = root / "stage_sym"
                (stage / "sub").mkdir(parents=True)
                (stage / "sub" / "ok.txt").write_text("safe", encoding="utf-8")
                (stage / "sub" / "evil_link").symlink_to(outside / "secret.txt")
                merged = root / "merged_dest"
                arch_mod._merge_staged_tree(stage, merged)
                self.assertEqual((merged / "sub" / "ok.txt").read_text(encoding="utf-8"), "safe")
                self.assertFalse((merged / "sub" / "evil_link").exists())
                self.assertFalse((merged / "sub" / "evil_link").is_symlink())

            # 3. Split WinZip (.z01 + .zip) skips stdlib zipfile and requires 7z or bsdtar
            split_zip = root / "multi.zip"
            split_z01 = root / "multi.z01"
            split_zip.write_bytes(b"PK\x05\x06" + b"\x00" * 18)
            split_z01.write_bytes(b"PK\x07\x08data")
            with (
                patch.object(arch_mod, "find_7z", return_value=None),
                patch.object(arch_mod, "find_bsdtar", return_value=None),
                patch.object(arch_mod, "_safe_extract_zip", side_effect=AssertionError("zipfile must be skipped for .z01")),
            ):
                with self.assertRaises(RuntimeError) as ctx_err:
                    arch_mod.extract_archive(split_zip)
                self.assertIn("7-Zip", str(ctx_err.exception))

    def test_capture_monotonic_cancel_gen_and_headless_promotion_guards(self) -> None:
        br = MagicMock()
        br.settings = AppSettings(capture_auto_advance=True)
        cm = ChromiumCaptureManager(br)

        # Monotonic cancel_launch invalidates expected_cancel_gen without global clear race
        gen0 = cm._launch_cancel_gen
        cm.cancel_launch()
        self.assertGreater(cm._launch_cancel_gen, gen0)
        with self.assertRaises(_CaptureLaunchCancelled):
            cm.open_url(
                "https://example.com/file",
                {"id": "chrome", "path": "/bin/false", "name": "Chrome"},
                expected_cancel_gen=gen0,
            )

        # Aborted headless promotion when a newer session started must NOT clobber newer session's assistant UI status
        emitted: list[dict[str, Any]] = []
        cm._emit_assistant_status = lambda **kw: emitted.append(kw)  # type: ignore[method-assign]
        cm._headless_mode = True
        cm._session_seq = 5
        cm._context = {"orig_url": "https://old.example/file", "save_dir": "/tmp"}
        cm._active_browser_spec = {"id": "chrome", "path": "/bin/chrome", "name": "Chrome"}
        cm._suppress_human_gate_toast_url = "https://new.example/file"

        def _supersede_during_close(**_kw: Any) -> None:
            cm._session_seq = 6  # Newer session started concurrently

        cm._export_cookies = lambda **_kw: []  # type: ignore[method-assign]
        cm.close_window = _supersede_during_close  # type: ignore[method-assign]
        self.assertFalse(cm._promote_headless_to_visible())
        self.assertEqual(emitted, [])
        self.assertEqual(cm._suppress_human_gate_toast_url, "https://new.example/file")

        # CaptureSessionManager._launch_chromium_async skips open_url if cancelled before worker thread runs
        csm = CaptureSessionManager(MagicMock(), br)
        open_calls: list[str] = []
        csm._chromium.open_url = lambda *a, **kw: open_calls.append(str(a[0]))  # type: ignore[method-assign]
        with patch.object(threading.Thread, "start", lambda self_t: None):
            csm._launch_chromium_async(
                "https://example.com/a",
                {"id": "chrome"},
                save_dir="",
                grabbed_id="",
                replace_download_id="",
            )
        csm.cancel_active_session()
        self.assertEqual(open_calls, [])


class TestV184UiUxAndPolish(unittest.TestCase):
    """v1.8.4 UI/UX upgrades: Omnibar, Grabber dock, Settings search, Quotas strip & accessibility."""

    def test_v184_css_focus_rules_cap_pill_flex_shrink_and_webkit_backdrop_parity(self) -> None:
        styles_css = (REPO_ROOT / "aether_dl" / "ui" / "styles.css").read_text(encoding="utf-8")
        tokens_css = (REPO_ROOT / "aether_dl" / "ui" / "css" / "tokens_shell.css").read_text(encoding="utf-8")
        # Inward focus-visible offset prevents clipping inside overflow:hidden containers
        self.assertRegex(styles_css, r"\.pkg-header:focus-visible[\s\S]{0,120}outline-offset:\s*-2px")
        # Capture pill action & close buttons must not squish under responsive clamp() width
        self.assertRegex(tokens_css, r"\.cap-pill-btn\s*\{[^}]*flex-shrink:\s*0")
        self.assertRegex(tokens_css, r"\.cap-pill-close\s*\{[^}]*flex-shrink:\s*0")
        # Every backdrop-filter declaration across all UI CSS files must pair with -webkit-backdrop-filter
        for css_file in [
            REPO_ROOT / "aether_dl" / "ui" / "styles.css",
            *sorted((REPO_ROOT / "aether_dl" / "ui" / "css").glob("*.css")),
        ]:
            txt = css_file.read_text(encoding="utf-8")
            for block in re.findall(r"\{[^{}]*backdrop-filter:[^{}]*\}", txt):
                self.assertIn("-webkit-backdrop-filter:", block, f"Missing -webkit-backdrop-filter in {css_file.name}")

    @unittest.skipIf(JSC is None, "JavaScriptCore 6.0 GI typelib required")
    def test_settings_search_hides_proxy_list_and_localized_dual_stack_badge_works_across_locales(self) -> None:
        assert JSC is not None
        # Verify localized dual-stack direct_cooling badge replacement works across ALL 12 locales
        ctx = JSC.Context.new()
        ctx.evaluate("var window = globalThis; window.__AETHER_I18N_DATA = {};", -1)
        for bundle in sorted((REPO_ROOT / "aether_dl" / "ui" / "i18n").glob("*.js")):
            ctx.evaluate(bundle.read_text(encoding="utf-8"), -1)
        for loc in ("en", "de", "es", "fr", "pt", "it", "ru", "pl", "tr", "ja", "zh", "ko"):
            out = _eval_jsc_json(
                ctx,
                f"""
                (function () {{
                  var dict = window.__AETHER_I18N_DATA[{json.dumps(loc)}];
                  var base = dict["quotas.direct_cooling"] || "";
                  var famLabel = "IPv4 + IPv6";
                  var replaced = /\\([^)]+\\)/.test(base)
                    ? base.replace(/\\([^)]+\\)/, "(" + famLabel + ")")
                    : base + " (" + famLabel + ")";
                  return JSON.stringify({{
                    hasBase: base.length > 0,
                    replaced: replaced,
                    hasSearchPh: typeof dict["settings.search_placeholder"] === "string" && dict["settings.search_placeholder"].length > 0,
                    hasOpenExt: typeof dict["dl.card.open_extracted"] === "string" && dict["dl.card.open_extracted"].length > 0
                  }});
                }})()
                """,
            )
            self.assertTrue(out["hasBase"], f"Missing quotas.direct_cooling in {loc}")
            self.assertIn("(IPv4 + IPv6)", out["replaced"], f"Dual-stack badge failed in {loc}: {out['replaced']}")
            self.assertTrue(out["hasSearchPh"], f"Missing settings.search_placeholder in {loc}")
            self.assertTrue(out["hasOpenExt"], f"Missing dl.card.open_extracted in {loc}")

        # Verify commands_events.js scopes selection guard to clicked card & guards Ctrl+Enter on .pkg-header
        cmd_js = (REPO_ROOT / "aether_dl" / "ui" / "js" / "commands_events.js").read_text(encoding="utf-8")
        self.assertIn("card.contains(sel.anchorNode)", cmd_js)
        self.assertIn("!e.ctrlKey &&", cmd_js)

        # Verify layoutSettingsMasonry filters .proxy-list on unrelated searches and keeps matching .proxy-row visible
        pop_js = (REPO_ROOT / "aether_dl" / "ui" / "js" / "popovers_settings_telemetry.js").read_text(encoding="utf-8")
        self.assertIn('card.querySelectorAll(".proxy-list")', pop_js)
        self.assertIn("hasMatchedProxyRow", pop_js)


if __name__ == "__main__":
    unittest.main()
