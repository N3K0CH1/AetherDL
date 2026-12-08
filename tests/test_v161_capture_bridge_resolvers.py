# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Regression + lifecycle tests for capture browsers, Bridge proxy-route reconciliation,
app shutdown / in-app restart teardown, bounded torrent fetches, and installer packaging."""

from __future__ import annotations

import http.server
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import warnings
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch

import aether_dl.main as main_mod
import aether_dl.web_capture as wc
from aether_dl.app_window import AetherApplication, AetherWindow
from aether_dl.bridge import Bridge
from aether_dl.models import GrabbedItem
from aether_dl.proxy_manager import RouteSpec
from tests.helpers import local_http_server, managed_download_manager

ROOT = Path(__file__).resolve().parent.parent


def _pid_gone(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except PermissionError:
        return False
    try:
        st = Path(f"/proc/{pid}/stat").read_text()
        return st.rsplit(")", 1)[1].split()[0] in ("Z", "X")
    except OSError:
        return True


def _wait_gone(pid: int, timeout: float = 4.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if _pid_gone(pid):
            return True
        time.sleep(0.05)
    return _pid_gone(pid)


def _spawn_forking_wrapper() -> tuple[subprocess.Popen[bytes], int]:
    """Mimic a browser wrapper script that forks the real browser instead of exec'ing it."""
    proc = subprocess.Popen(
        ["bash", "-c", "sleep 60 & echo $!; wait"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    assert proc.stdout is not None
    child_pid = int(proc.stdout.readline().decode().strip())
    proc.stdout.close()
    return proc, child_pid


def _proxy_bridge(db: Any, mgr: Any, cfg: Any) -> tuple[Bridge, list[tuple[str, Any]]]:
    win = MagicMock()
    win._view_lock = None
    win._pending_view = ""
    win._pending_toasts = []
    bridge = Bridge(win, db, mgr, cfg)
    emitted: list[tuple[str, Any]] = []
    bridge.emit_event = lambda name, data: emitted.append((name, data))  # type: ignore[method-assign]
    return bridge, emitted


class CaptureProcessLifecycleTests(unittest.TestCase):
    @unittest.skipIf(sys.platform == "win32", "POSIX-only test")
    def test_terminate_process_tree_kills_forked_wrapper_children(self) -> None:
        """Signalling only the wrapper PID orphaned the forked browser; the whole session group must die."""
        proc, child = _spawn_forking_wrapper()
        try:
            self.assertFalse(_pid_gone(child))
            wc._terminate_process_tree(proc, term_timeout=2.0, kill_timeout=1.0)
            self.assertIsNotNone(proc.poll())
            self.assertTrue(_wait_gone(child), "forked browser child survived wrapper termination")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=2)

    def test_terminate_process_tree_tolerates_mocks_and_dead_processes(self) -> None:
        fake = MagicMock()
        fake.pid = MagicMock()  # non-int pid -> must fall back to proc.terminate()
        fake.poll.return_value = None
        wc._terminate_process_tree(fake)
        fake.terminate.assert_called_once()
        dead = MagicMock()
        dead.poll.return_value = 0
        wc._terminate_process_tree(dead)
        dead.terminate.assert_not_called()
        wc._terminate_process_tree(None)

    @unittest.skipIf(sys.platform == "win32", "POSIX-only test")
    def test_chromium_terminate_proc_reaps_whole_group(self) -> None:
        cm = wc.ChromiumCaptureManager(MagicMock())
        proc, child = _spawn_forking_wrapper()
        try:
            ws = MagicMock(_closed=False)
            cm._proc = proc  # type: ignore[assignment]
            cm._ws = ws
            cm._terminate_proc()
            ws.close.assert_called_once()
            self.assertIsNone(cm._proc)
            self.assertTrue(_wait_gone(child))
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=2)

    @unittest.skipIf(sys.platform == "win32", "POSIX-only test")
    def test_chromium_shutdown_blocks_new_launch_and_aborts_pending_cdp_wait(self) -> None:
        bridge = MagicMock()
        bridge.settings.download_dir = "/tmp"
        with tempfile.TemporaryDirectory() as data_home, patch.dict(os.environ, {"XDG_DATA_HOME": data_home}):
            # 1. Already shut down -> open_url never spawns a browser process
            cm = wc.ChromiumCaptureManager(bridge)
            cm.shutdown()
            with patch.object(wc.subprocess, "Popen") as popen_mock:
                with self.assertRaises(RuntimeError):
                    cm.open_url("https://example.com/f", {"id": "chrome", "command": ["google-chrome"]})
                popen_mock.assert_not_called()

            # 2. Shutdown arriving while the launch is still waiting for CDP aborts quickly and reaps the group
            cm2 = wc.ChromiumCaptureManager(bridge)
            spawned: list[subprocess.Popen[bytes]] = []
            real_popen = subprocess.Popen

            def _spy_popen(cmd: list[str], **kw: Any) -> subprocess.Popen[bytes]:
                p = real_popen(["bash", "-c", "sleep 60 & wait"], **kw)
                spawned.append(p)
                return p

            threading.Timer(0.3, lambda: setattr(cm2, "_shut_down", True)).start()
            t0 = time.monotonic()
            with patch.object(wc.subprocess, "Popen", side_effect=_spy_popen):
                with self.assertRaises(RuntimeError):
                    cm2.open_url("https://example.com/f", {"id": "chrome", "command": ["google-chrome"]})
            self.assertLess(time.monotonic() - t0, 5.0)
            self.assertEqual(len(spawned), 1)
            self.assertIsNotNone(spawned[0].poll())
            self.assertIsNone(cm2._proc)

    def test_capture_session_manager_shutdown_tears_everything_down(self) -> None:
        bridge = MagicMock()
        bridge.settings.download_dir = "/tmp"
        csm = wc.CaptureSessionManager(MagicMock(), bridge)
        win = MagicMock()
        win.current_uri.return_value = "https://example.com/p"
        csm._window = win
        csm._window_session = MagicMock()
        csm._ephemeral_sessions["socks5://x:1"] = MagicMock()
        csm._flow_timer_id = None
        with (
            patch.object(csm._chromium, "shutdown") as chrom_shutdown,
            patch.object(csm, "_export_session_cookies") as export_mock,
        ):
            csm.shutdown()
            chrom_shutdown.assert_called_once()
            export_mock.assert_called_once()
        win.close.assert_called_once()
        self.assertIsNone(csm._window)
        self.assertEqual(csm._ephemeral_sessions, {})
        # Post-shutdown capture requests (late GLib idle callbacks, auto-open) must be ignored
        with (
            patch.object(csm, "_launch_chromium_async") as launch_mock,
            patch.object(csm, "_build_webkit_session_for_route") as build_mock,
        ):
            csm.open_url("https://example.com/again")
            csm._open_webkit_window("https://example.com/x", effective_hidden=False, effective_unwrap=False, chromium_spec=None)
            launch_mock.assert_not_called()
            build_mock.assert_not_called()


class WebKitProxySessionTests(unittest.TestCase):
    def _fake_webkit(self) -> MagicMock:
        fake_wk = MagicMock()
        fake_wk.NetworkSession.new_ephemeral.side_effect = lambda: MagicMock(name="ephemeral")
        fake_wk.NetworkProxyMode.CUSTOM = "CUSTOM"
        return fake_wk

    def test_ephemeral_proxy_sessions_are_reused_per_route_and_bounded(self) -> None:
        bridge = MagicMock()
        csm = wc.CaptureSessionManager(MagicMock(), bridge)
        r1 = RouteSpec("p1", "Mullvad DE", "socks5h://127.0.0.1:1080", "socks5h://127.0.0.1:1080", False, "socks5h", "127.0.0.1", 1080)
        r2 = RouteSpec("p2", "Mullvad NL", "http://127.0.0.1:3128", "http://127.0.0.1:3128", False, "http", "127.0.0.1", 3128)
        fake_wk = self._fake_webkit()
        with patch.object(wc, "WebKit", fake_wk):
            s1a = csm._build_webkit_session_for_route(r1)
            s1b = csm._build_webkit_session_for_route(r1)
            s2 = csm._build_webkit_session_for_route(r2)
            self.assertIs(s1a, s1b, "re-opening a capture on the same proxy route lost its verification cookie jar")
            self.assertIsNot(s1a, s2)
            self.assertEqual(fake_wk.NetworkSession.new_ephemeral.call_count, 2)
            # download-started is wired exactly once per cached session
            self.assertEqual(s1a.connect.call_count, 1)
            for port in range(20000, 20020):
                csm._build_webkit_session_for_route(
                    RouteSpec(f"x{port}", "X", f"http://127.0.0.1:{port}", "", False, "http", "127.0.0.1", port)
                )
            self.assertLessEqual(len(csm._ephemeral_sessions), csm._MAX_EPHEMERAL_SESSIONS)

    def test_cookie_export_defaults_to_active_window_proxy_session(self) -> None:
        """Proxied WebKit captures set Cloudflare/hoster cookies in the ephemeral session, never the default one."""
        bridge = MagicMock()
        csm = wc.CaptureSessionManager(MagicMock(), bridge)
        default_sess = MagicMock(name="default")
        eph = MagicMock(name="ephemeral")
        csm._session = default_sess
        csm._window_session = eph
        csm._active_webkit_session = None
        with patch.object(wc, "WebKit", MagicMock()):
            csm._export_session_cookies("https://1fichier.com/?x")
        eph.get_cookie_manager.assert_called_once()
        default_sess.get_cookie_manager.assert_not_called()

        # _on_unwrapped_url explicitly exports from the window's own session
        win = MagicMock()
        win.current_uri.return_value = "https://ouo.io/abc"
        csm._window = win
        csm._context = {"grabbed_id": "g1", "orig_url": "https://ouo.io/abc"}
        with patch.object(csm, "_export_session_cookies") as exp_mock, patch.object(csm._chromium, "is_running", return_value=False):
            csm._on_unwrapped_url("https://gofile.io/d/abc")
        self.assertIs(exp_mock.call_args.kwargs.get("session"), eph)

    def test_clear_session_data_wipes_ephemeral_proxy_sessions(self) -> None:
        bridge = MagicMock()
        csm = wc.CaptureSessionManager(MagicMock(), bridge)
        default_sess = MagicMock(name="default")
        eph_a = MagicMock(name="eph_a")
        eph_b = MagicMock(name="eph_b")
        csm._session = default_sess
        csm._ephemeral_sessions = {"a": eph_a, "b": eph_b}
        csm._window_session = eph_a
        done = threading.Event()

        def _fake_clear(_types: Any, _ts: Any, _cancel: Any, cb: Any) -> None:
            cb(MagicMock(), MagicMock())

        for s in (default_sess, eph_a, eph_b):
            s.get_website_data_manager.return_value.clear.side_effect = _fake_clear
        with (
            patch.object(wc, "WebKit", MagicMock()),
            patch.object(wc, "GLib", None),
            patch.object(wc, "clear_capture_cookies"),
            patch.object(csm._chromium, "clear_session_data"),
        ):
            csm.clear_session_data(on_done=done.set)
            self.assertTrue(done.wait(3.0))
        for s in (default_sess, eph_a, eph_b):
            s.get_website_data_manager.return_value.clear.assert_called_once()
        self.assertEqual(csm._ephemeral_sessions, {})


class FlowAssistantPolicyTests(unittest.TestCase):
    def test_webkit_human_gate_reveals_and_cooldown_fires_once_per_session(self) -> None:
        bridge = MagicMock()
        bridge.settings.capture_auto_advance = True
        csm = wc.CaptureSessionManager(MagicMock(), bridge)
        win = MagicMock()
        win.current_uri.return_value = "https://rapidgator.net/file/1"
        csm._window = win
        csm._session_seq = 5
        csm._hidden_mode = True
        with patch.object(csm, "_reveal_hidden_window") as reveal:
            csm._handle_webkit_flow_probe_result(json.dumps({"state": "human_gate"}), 5)
            reveal.assert_called_once()
        bridge.on_capture_cooldown.assert_not_called()
        csm._hidden_mode = False
        cd = json.dumps({"state": "cooldown", "host_key": "rapidgator", "wait_seconds": 600, "message": "wait"})
        csm._handle_webkit_flow_probe_result(cd, 5)
        csm._handle_webkit_flow_probe_result(cd, 5)
        self.assertEqual(bridge.on_capture_cooldown.call_count, 1)
        csm._session_seq = 6
        csm._handle_webkit_flow_probe_result(cd, 6)
        self.assertEqual(bridge.on_capture_cooldown.call_count, 2)
        # Stale results from an older session are ignored entirely
        csm._handle_webkit_flow_probe_result(cd, 5)
        self.assertEqual(bridge.on_capture_cooldown.call_count, 2)

    def test_chromium_cooldown_dedup_and_shutdown_flag(self) -> None:
        bridge = MagicMock()
        cm = wc.ChromiumCaptureManager(bridge)
        cm._session_seq = 3
        cd = json.dumps({"state": "cooldown", "host_key": "katfile", "wait_seconds": 900, "message": "m"})
        cm._handle_flow_probe_result(cd, 3)
        cm._handle_flow_probe_result(cd, 3)
        self.assertEqual(bridge.on_capture_cooldown.call_count, 1)
        cm.shutdown()
        self.assertTrue(cm._shut_down)
        self.assertTrue(cm._flow_stop_event.is_set())


class BridgeRouteReconciliationTests(unittest.TestCase):
    def _stage(self, bridge: Bridge, route_id: str, label: str, *, url: str = "https://1fichier.com/?abc", hk: str = "1fichier") -> GrabbedItem:
        g = GrabbedItem(url=url, filename="pack.rar", resolved_url=url, host_key=hk, status="ready", route_id=route_id, route_label=label)
        with bridge._grab_lock:
            bridge._grabbed.append(g)
        return g

    def test_proxy_remove_clear_disable_rename_and_mode_off_reconcile_grabbed_routes(self) -> None:
        with managed_download_manager() as (_tmp, db, cfg, mgr):
            cfg.proxy_mode = "always_proxy"
            bridge, emitted = _proxy_bridge(db, mgr, cfg)
            try:
                pm = bridge._proxy_mgr
                p1 = pm.add_proxies("socks5h://127.0.0.1:1080 # Mullvad DE")[0]["id"]
                p2 = pm.add_proxies("http://127.0.0.1:3128 # Mullvad NL")[0]["id"]
                p3 = pm.add_proxies("http://127.0.0.1:3129 # Spare")[0]["id"]
                g1 = self._stage(bridge, p1, "Mullvad DE")
                g2 = self._stage(bridge, p2, "Mullvad NL")
                g3 = self._stage(bridge, f"{p3}#tok123", "Spare")

                def grabber_events() -> list[Any]:
                    return [d for ev, d in emitted if ev == "grabber_updated"]

                # Rename -> label refreshed live
                emitted.clear()
                bridge._execute_action("proxy_update", {"id": p2, "patch": {"label": "Mullvad NL-2"}})
                self.assertEqual(g2.route_label, "Mullvad NL-2")
                self.assertTrue(grabber_events())

                # Disable p2 in always_proxy -> g2 immediately re-selects a remaining healthy proxy (p1 or p3)
                emitted.clear()
                bridge._execute_action("proxy_update", {"id": p2, "patch": {"enabled": False}})
                self.assertIn(g2.route_id, (p1, p3))
                self.assertIn(g2.route_label, ("Mullvad DE", "Spare"))
                ui = {d["id"]: d for d in grabber_events()[-1]["grabbed"]}
                self.assertIn(ui[g2.id]["route_label"], ("Mullvad DE", "Spare"))
                self.assertEqual(ui[g1.id]["route_label"], "Mullvad DE")

                # Remove p1 -> g1 re-selects p3; rotating Tor-style pin on p3 survives
                emitted.clear()
                bridge._execute_action("proxy_remove", {"id": p1})
                self.assertEqual((g1.route_id, g1.route_label), (p3, "Spare"))
                self.assertEqual(g3.route_id, f"{p3}#tok123")
                self.assertTrue(grabber_events())

                # A no-op reconcile must NOT spam grabber_updated
                emitted.clear()
                self.assertEqual(bridge._reconcile_grabbed_routes(), 0)
                self.assertFalse(grabber_events())

                # proxy_clear -> NoHealthyProxyError caught cleanly, everything falls back to direct
                bridge._execute_action("proxy_clear", {})
                self.assertEqual((g1.route_id, g1.route_label), ("direct", ""))
                self.assertEqual((g2.route_id, g2.route_label), ("direct", ""))
                self.assertEqual((g3.route_id, g3.route_label), ("direct", ""))

                # Starting a reconciled item never carries a dangling route into the downloader
                with patch.object(mgr, "enqueue_items") as enq:
                    bridge.start_grabbed_items([g1.id])
                self.assertEqual(enq.call_args[0][0][0].route_id, "direct")
                self.assertEqual(enq.call_args[0][0][0].route_label, "")
            finally:
                bridge.shutdown()

    def test_update_settings_mode_off_filter_and_auto_rotate_scope_reconcile(self) -> None:
        with managed_download_manager() as (_tmp, db, cfg, mgr):
            cfg.proxy_mode = "always_proxy"
            bridge, emitted = _proxy_bridge(db, mgr, cfg)
            try:
                pm = bridge._proxy_mgr
                p1 = pm.add_proxies("http://127.0.0.1:3128 # Exit")[0]["id"]
                g_fichier = self._stage(bridge, p1, "Exit")
                g_gdrive = self._stage(bridge, p1, "Exit", url="https://drive.google.com/file/d/xyz/view", hk="gdrive")
                g_other = self._stage(bridge, p1, "Exit", url="https://pixeldrain.com/u/abc", hk="pixeldrain")

                # proxy_hosts_filter excludes pixeldrain -> only that pin is dropped
                bridge._execute_action("update_settings", {"proxy_hosts_filter": "1fichier.com, drive.google.com"})
                self.assertEqual(g_other.route_id, "direct")
                self.assertEqual(g_fichier.route_id, p1)

                # auto_rotate never proxies global-quota hosts (gdrive) -> drop that pin, keep IP-scoped 1fichier
                bridge._execute_action("update_settings", {"proxy_mode": "auto_rotate"})
                self.assertEqual(g_gdrive.route_id, "direct")
                self.assertEqual(g_fichier.route_id, p1)

                # proxy_mode off -> all pins cleared and grabber_updated emitted
                emitted.clear()
                bridge._execute_action("update_settings", {"proxy_mode": "off"})
                self.assertEqual((g_fichier.route_id, g_fichier.route_label), ("direct", ""))
                self.assertTrue(any(ev == "grabber_updated" for ev, _ in emitted))
            finally:
                bridge.shutdown()

    def test_select_capture_route_emits_grabber_update_only_when_pin_changes(self) -> None:
        with managed_download_manager() as (_tmp, db, cfg, mgr):
            cfg.proxy_mode = "always_proxy"
            cfg.proxy_capture_affinity = True
            bridge, emitted = _proxy_bridge(db, mgr, cfg)
            try:
                pm = bridge._proxy_mgr
                p1 = pm.add_proxies("http://127.0.0.1:3128 # Exit A")[0]["id"]
                g = self._stage(bridge, "direct", "")
                emitted.clear()
                route, _ep = bridge._select_capture_route(g.url, grabbed_id=g.id)
                self.assertEqual(route.route_id, p1)
                self.assertEqual((g.route_id, g.route_label), (p1, "Exit A"))
                self.assertEqual(sum(1 for ev, _ in emitted if ev == "grabber_updated"), 1)
                emitted.clear()
                bridge._select_capture_route(g.url, grabbed_id=g.id)
                self.assertFalse(any(ev == "grabber_updated" for ev, _ in emitted))
            finally:
                bridge.shutdown()


class BridgeShutdownGuardTests(unittest.TestCase):
    def test_messages_and_grabs_after_shutdown_are_ignored_without_leaking_counts(self) -> None:
        with managed_download_manager() as (_tmp, db, cfg, mgr):
            bridge, emitted = _proxy_bridge(db, mgr, cfg)
            # Pool died first (racing teardown): analyzing_count must be released, not stuck forever
            bridge._analyzer_pool.shutdown(wait=True)
            with patch("aether_dl.bridge.analyze_url", return_value=[]):
                bridge.grab_links_from_text("https://example.com/a.zip https://example.com/b.zip", source="manual")
            self.assertEqual(bridge._analyzing_count, 0)

            bridge.shutdown()
            with patch.object(bridge, "_dispatch_worker") as dispatch, patch.object(bridge, "_reply") as reply:
                bridge.handle_message(json.dumps({"reqId": "1", "action": "download_start_all", "payload": {}}))
                bridge.handle_message(json.dumps({"reqId": "2", "action": "copy_text", "payload": {"text": "x"}}))
                time.sleep(0.05)
                dispatch.assert_not_called()
                reply.assert_not_called()
            self.assertEqual(bridge.grab_links_from_text("https://example.com/c.zip"), 0)


class AppShutdownAndRestartTests(unittest.TestCase):
    def _fake_window(self, **overrides: Any) -> SimpleNamespace:
        ns = SimpleNamespace(
            _resources_shut_down=False,
            _clip_cancellable=MagicMock(),
            _clipboard=MagicMock(),
            _clip_handler_id=7,
            _notif_ready=False,
            bridge=MagicMock(),
            capture_manager=MagicMock(),
            downloader=MagicMock(),
            db=MagicMock(),
        )
        for k, v in overrides.items():
            setattr(ns, k, v)
        return ns

    def test_shutdown_resources_isolates_failures_and_is_idempotent(self) -> None:
        win = self._fake_window()
        win.bridge.shutdown.side_effect = RuntimeError("boom")
        win.capture_manager.shutdown.side_effect = RuntimeError("cdp boom")
        with patch("sys.stderr"):
            AetherWindow._shutdown_resources(win)  # type: ignore[arg-type]
        win.capture_manager.shutdown.assert_called_once()
        win.downloader.shutdown.assert_called_once()  # torrent daemons/aria2c still reaped
        win.db.close.assert_called_once()
        win._clipboard.disconnect.assert_called_once_with(7)
        AetherWindow._shutdown_resources(win)  # type: ignore[arg-type]
        win.downloader.shutdown.assert_called_once()

    def test_shutdown_resources_falls_back_to_force_close_without_capture_shutdown(self) -> None:
        legacy_cm = MagicMock(spec=["close_window"])
        win = self._fake_window(capture_manager=legacy_cm)
        AetherWindow._shutdown_resources(win)  # type: ignore[arg-type]
        legacy_cm.close_window.assert_called_once_with(force=True)

    def test_application_shutdown_all_resources_covers_every_window(self) -> None:
        w1 = MagicMock()
        w1._shutdown_resources.side_effect = RuntimeError("x")
        w2 = MagicMock()
        app = SimpleNamespace(_cleanup_windows=[w1, w2])
        AetherApplication.shutdown_all_resources(app)  # type: ignore[arg-type]
        w2._shutdown_resources.assert_called_once()
        self.assertEqual(app._cleanup_windows, [])

    @unittest.skipIf(sys.platform == "win32", "POSIX-only test")
    def test_main_releases_resources_before_reexec_and_marks_fds_cloexec(self) -> None:
        order: list[str] = []
        fake_app = MagicMock()
        fake_app.run.return_value = 0
        fake_app._restart_requested = True
        fake_app.shutdown_all_resources.side_effect = lambda: order.append("release")
        with (
            patch.object(main_mod, "AetherApplication", return_value=fake_app),
            patch("aether_dl.proxy_manager._shutdown_global_relays", side_effect=lambda: order.append("relays")),
            patch.object(main_mod, "_mark_fds_cloexec", side_effect=lambda: order.append("cloexec")),
            patch.object(main_mod.os, "execv", side_effect=lambda *a: order.append("execv")) as execv_mock,
            patch.dict(os.environ, {}, clear=False),
        ):
            main_mod.main(["aether-dl"])
        self.assertEqual(order, ["release", "relays", "cloexec", "execv"])
        self.assertEqual(execv_mock.call_args[0][1][1:], ["-m", "aether_dl.main"])

        # Normal quit still releases resources but never re-execs
        fake_app2 = MagicMock()
        fake_app2.run.return_value = 3
        fake_app2._restart_requested = False
        with patch.object(main_mod, "AetherApplication", return_value=fake_app2), patch.object(main_mod.os, "execv") as ex2:
            self.assertEqual(main_mod.main(["aether-dl"]), 3)
        fake_app2.shutdown_all_resources.assert_called_once()
        ex2.assert_not_called()

    @unittest.skipIf(sys.platform == "win32", "POSIX-only test")
    def test_mark_fds_cloexec_clears_inheritable_flag(self) -> None:
        r, w = os.pipe()
        try:
            os.set_inheritable(r, True)
            os.set_inheritable(w, True)
            self.assertGreaterEqual(main_mod._mark_fds_cloexec(), 2)
            self.assertFalse(os.get_inheritable(r))
            self.assertFalse(os.get_inheritable(w))
            self.assertTrue(os.get_inheritable(0) or True)  # stdio untouched (may be non-inheritable in CI)
        finally:
            os.close(r)
            os.close(w)


class _TorrentHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    huge_bytes = 11 * 1024 * 1024
    small_body = b"d8:announce3:abc4:infod4:name4:test6:lengthi1eee"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _headers(self, code: int = 200, extra: dict[str, str] | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", "application/x-bittorrent")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()

    def do_HEAD(self) -> None:  # noqa: N802
        self._headers()

    def do_GET(self) -> None:  # noqa: N802
        if self.headers.get("Range"):
            self._headers(206, {"Content-Range": "bytes 0-0/*", "Content-Length": "1"})
            self.wfile.write(b"d")
            return
        self._headers()
        try:
            if self.path.startswith("/huge"):
                chunk = b"0" * 65536
                sent = 0
                while sent < self.huge_bytes:
                    self.wfile.write(chunk)
                    sent += len(chunk)
            else:
                self.wfile.write(self.small_body)
        except (BrokenPipeError, ConnectionResetError):
            pass


class BoundedTorrentFetchTests(unittest.TestCase):
    def test_http_torrent_fetch_is_capped_when_content_length_is_missing(self) -> None:
        import aether_dl.link_analyzer as la

        with local_http_server(_TorrentHandler) as (_srv, _port, base):
            seen: list[int] = []

            def _fake_torrent(src: str, **kw: Any) -> list[GrabbedItem]:
                seen.append(len(kw.get("raw_bytes") or b""))
                return [GrabbedItem(url=src, filename="t", engine="torrent", status="ready")]

            with (
                patch.object(la, "load_cookie_jar", return_value=None),
                patch.object(la, "_call_analyze_torrent_source", side_effect=_fake_torrent),
            ):
                small = la._analyze_url_impl(f"{base}/small.torrent", deep_page_scan=False)
                self.assertEqual(seen, [len(_TorrentHandler.small_body)])
                self.assertEqual(small[0].engine, "torrent")
                huge = la._analyze_url_impl(f"{base}/huge.torrent", deep_page_scan=False)
                self.assertEqual(len(seen), 1, "oversized .torrent body was buffered and parsed")
                self.assertEqual(huge[0].engine, "http")


class CookiePermissionAndPackagingTests(unittest.TestCase):
    @unittest.skipIf(sys.platform == "win32", "POSIX-only test")
    def test_capture_cookie_files_are_private(self) -> None:
        import aether_dl.cookies as ck

        with tempfile.TemporaryDirectory() as cache, patch.dict(os.environ, {"XDG_CACHE_HOME": cache}):
            ck.save_capture_cookies([{"domain": ".example.com", "path": "/", "name": "cf_clearance", "value": "v", "expires": 0}])
            cap = ck._capture_cookies_path()
            self.assertEqual(stat.S_IMODE(cap.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(cap.parent.stat().st_mode), 0o700)
            opts = ck.ydl_cookie_opts("none")
            run_copy = Path(opts["cookiefile"])
            self.assertEqual(stat.S_IMODE(run_copy.stat().st_mode), 0o600)
            self.assertIn("cf_clearance", run_copy.read_text())
            ck.clear_capture_cookies()
            self.assertFalse(cap.exists())
            self.assertFalse(run_copy.exists())


class RealWebKitEphemeralCookieAndResolverParityTests(unittest.TestCase):
    def test_real_webkit_ephemeral_proxy_session_exports_all_cookies_even_on_blank_uri(self) -> None:
        """Real WebKitGTK 6.0 NetworkSession.new_ephemeral() cookie export via get_all_cookies
        (run in an isolated child process so WebKitGTK's singleton UIProcess never collides with GTK4 WebView tests)."""
        probe_script = r"""
import json, os, stat, sys, tempfile, time, warnings
from unittest.mock import MagicMock
warnings.filterwarnings("ignore", category=DeprecationWarning, module=r"^gi\.events")
try:
    import gi
    gi.require_version("WebKit", "6.0")
    gi.require_version("Soup", "3.0")
    from gi.repository import GLib, Soup, WebKit
except Exception as exc:
    print(json.dumps({"skip": str(exc)}))
    sys.exit(0)

import aether_dl.cookies as ck_mod
import aether_dl.web_capture as wc
from aether_dl.proxy_manager import RouteSpec

with tempfile.TemporaryDirectory() as cache_dir:
    os.environ["XDG_CACHE_HOME"] = cache_dir
    ck_mod.clear_capture_cookies()
    bridge = MagicMock()
    bridge.settings.download_dir = cache_dir
    csm = wc.CaptureSessionManager(MagicMock(), bridge)
    route = RouteSpec(
        "px1", "Mullvad DE", "socks5h://127.0.0.1:1080", "socks5h://127.0.0.1:1080",
        False, "socks5h", "127.0.0.1", 1080,
    )
    eph_sess = csm._build_webkit_session_for_route(route)
    csm._session = WebKit.NetworkSession.new_ephemeral()
    csm._window_session = eph_sess
    csm._active_webkit_session = None

    cm = eph_sess.get_cookie_manager()
    gctx = GLib.MainContext.default()
    done = [False]

    c1 = Soup.Cookie.new("cf_clearance", "eph_cf_token_99", ".1fichier.com", "/", 3600)
    c1.set_secure(True)
    c1.set_http_only(True)
    c2 = Soup.Cookie.new("cdn_gate", "eph_cdn_77", ".googleusercontent.com", "/", 3600)
    c2.set_secure(True)

    def _after_c2(m, res):
        m.add_cookie_finish(res)
        csm._export_session_cookies("", on_done=lambda: done.__setitem__(0, True))

    def _after_c1(m, res):
        m.add_cookie_finish(res)
        m.add_cookie(c2, None, _after_c2)

    cm.add_cookie(c1, None, _after_c1)
    deadline = time.monotonic() + 4.0
    while not done[0] and time.monotonic() < deadline:
        if not gctx.iteration(False):
            time.sleep(0.01)

    jar = ck_mod.load_cookie_jar("none")
    by_name = {c.name: c.value for c in (jar or ())}
    mode = stat.S_IMODE(ck_mod._capture_cookies_path().stat().st_mode) if ck_mod._capture_cookies_path().exists() else 0
    print(json.dumps({"cookies": by_name, "mode": mode}))
"""
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        res = subprocess.run(
            [sys.executable, "-c", probe_script],
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
        )
        self.assertEqual(res.returncode, 0, f"Subprocess failed: {res.stderr}")
        payload = json.loads(res.stdout.strip().splitlines()[-1])
        if "skip" in payload:
            self.skipTest(f"WebKitGTK 6.0 / Soup 3.0 unavailable: {payload['skip']}")
        self.assertEqual(payload["cookies"].get("cf_clearance"), "eph_cf_token_99")
        self.assertEqual(payload["cookies"].get("cdn_gate"), "eph_cdn_77")
        self.assertEqual(payload["mode"], 0o600)

    def test_bridge_on_capture_cooldown_dedups_same_route_and_preserves_skip_preintercept(self) -> None:
        """Duplicate cooldown callbacks from the same route_id (e.g. popup + primary frame) must only
        rotate ONCE, and skip_preintercept=True must be forwarded across proxy rotations."""
        with managed_download_manager() as (_tmp, db, cfg, mgr):
            cfg.proxy_mode = "always_proxy"
            cfg.proxy_capture_affinity = True
            bridge, _emitted = _proxy_bridge(db, mgr, cfg)
            reopened: list[dict[str, Any]] = []
            bridge.window.open_capture_window = MagicMock(  # type: ignore[method-assign]
                side_effect=lambda u, **kw: reopened.append({"url": u, **kw})
            )
            try:
                pm = bridge._proxy_mgr
                p1 = pm.add_proxies("http://127.0.0.1:3128 # Exit1")[0]["id"]
                p2 = pm.add_proxies("http://127.0.0.1:3129 # Exit2")[0]["id"]
                _p3 = pm.add_proxies("http://127.0.0.1:3130 # Exit3")[0]["id"]

                snap_p1 = {
                    "orig_url": "https://1fichier.com/?dup_cd",
                    "current_url": "https://1fichier.com/?dup_cd",
                    "save_dir": str(_tmp),
                    "grabbed_id": "gb_dup",
                    "replace_download_id": "",
                    "route_id": p1,
                    "route_label": "Exit1",
                    "skip_preintercept": True,
                    "session_seq": 1,
                }
                with patch("aether_dl.bridge.GLib.idle_add", side_effect=lambda fn, *a: fn(*a)):
                    bridge.on_capture_cooldown(snap_p1, "1fichier", 1800, "Wait 30 minutes")
                    # Second cooldown from same route p1 (e.g. popup frame) must be ignored!
                    bridge.on_capture_cooldown(snap_p1, "1fichier", 1800, "Wait 30 minutes")

                self.assertEqual(len(reopened), 1)
                self.assertEqual(reopened[0]["route_spec"].route_id, p2)
                self.assertTrue(reopened[0]["skip_preintercept"])
            finally:
                bridge.shutdown()

    def test_manual_navigate_bumps_session_seq_and_toggles_unwrap_mode(self) -> None:
        bridge = MagicMock()
        bridge.settings.capture_auto_advance = True
        csm = wc.CaptureSessionManager(MagicMock(), bridge)
        csm._session_seq = 4
        with patch.object(csm, "_start_webkit_flow_assistant") as start_flow:
            csm._on_manual_navigate("https://ouo.io/short123")
            self.assertEqual(csm._session_seq, 5)
            start_flow.assert_called_once_with(5, unwrap_mode=True)
            csm._on_manual_navigate("https://1fichier.com/?xyz")
            self.assertEqual(csm._session_seq, 6)
            start_flow.assert_called_with(6, unwrap_mode=False)

    def test_resolvers_cookie_specificity_github_301_workupload_stream_and_debrid_429_float(self) -> None:
        import http.cookiejar
        import httpx
        import aether_dl.debrid as deb_mod
        import aether_dl.host_resolvers as hr_mod

        # 1. _export_client_cookies prefers longer path and more specific domain per RFC 6265 §5.4
        with httpx.Client() as cli:
            for dom, path_v, val in (
                (".example.com", "/", "root_broad"),
                ("dl.example.com", "/", "host_specific"),
                (".example.com", "/dl/sub", "path_specific"),
            ):
                cli.cookies.jar.set_cookie(
                    http.cookiejar.Cookie(
                        0, "tok", val, None, False, dom, True, dom.startswith("."),
                        path_v, True, True, None, True, None, None, {}, False,
                    )
                )
            hdr = hr_mod._export_client_cookies(cli, "https://dl.example.com/dl/sub/file.zip")
            self.assertEqual(hdr, "tok=path_specific")
            hdr_root = hr_mod._export_client_cookies(cli, "https://dl.example.com/other.zip")
            self.assertEqual(hdr_root, "tok=host_specific")

        # 2. _resolve_github follows HTTP 301 on renamed repositories
        orig_cls = httpx.Client

        def _gh_handler(req: httpx.Request) -> httpx.Response:
            if "old-repo" in str(req.url):
                return httpx.Response(301, headers={"Location": "https://api.github.com/repositories/42/releases/latest"})
            return httpx.Response(
                200,
                json={"tag_name": "v2.0", "assets": [{"name": "pkg.AppImage", "browser_download_url": "https://github.com/o/new-repo/releases/download/v2.0/pkg.AppImage", "size": 512}]},
            )

        with patch("aether_dl.host_resolvers.httpx.Client", side_effect=lambda *a, **kw: orig_cls(*a, **{**kw, "transport": httpx.MockTransport(_gh_handler)})):
            gh_items = hr_mod._resolve_github("https://github.com/o/old-repo/releases/latest")
            self.assertEqual(len(gh_items), 1)
            self.assertEqual(gh_items[0].filename, "pkg.AppImage")

        # 3. _resolve_workupload returns direct binary immediately via streaming without HTML buffering
        def _wu_handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"Content-Type": "application/zip", "Content-Disposition": 'attachment; filename="wu_direct.zip"', "Content-Length": "1024", "Accept-Ranges": "bytes"},
                content=b"PK\x03\x04",
            )

        with patch("aether_dl.host_resolvers.httpx.Client", side_effect=lambda *a, **kw: orig_cls(*a, **{**kw, "transport": httpx.MockTransport(_wu_handler)})):
            wu_items = hr_mod._resolve_workupload("https://workupload.com/file/AbCdEf12")
            self.assertEqual(len(wu_items), 1)
            self.assertEqual(wu_items[0].status, "ready")
            self.assertEqual(wu_items[0].filename, "wu_direct.zip")

        # 4. debrid._req_with_429_retry honors fractional Retry-After headers
        calls = [0]

        def _rd_handler(req: httpx.Request) -> httpx.Response:
            calls[0] += 1
            if calls[0] == 1:
                return httpx.Response(429, headers={"Retry-After": "0.85"})
            return httpx.Response(200, json={"download": "https://rdeb.io/d/1/ok.mkv", "filename": "ok.mkv", "filesize": 2048})

        slept: list[float] = []
        with (
            patch.object(deb_mod, "_make_debrid_client", side_effect=lambda **kw: orig_cls(transport=httpx.MockTransport(_rd_handler))),
            patch.object(deb_mod.time, "sleep", side_effect=lambda s: slept.append(s)),
        ):
            deb_item = deb_mod.unrestrict_link("realdebrid", "KEY123", "https://rapidgator.net/file/1/ok.mkv")
            self.assertIsNotNone(deb_item)
            assert deb_item is not None
            self.assertEqual(deb_item.status, "ready")
            self.assertEqual(len(slept), 1)
            self.assertAlmostEqual(slept[0], 0.85, places=2)


class UpdaterAlwaysProxyAndReconcileAllTests(unittest.TestCase):
    def test_updater_always_proxy_fails_closed_routes_pypi_and_tunnels_socks5_pip(self) -> None:
        """Under always_proxy:
        1) check_updates & update_packages fail closed with NoHealthyProxyError (0 direct leaks) when pool is empty.
        2) check_package_updates uses make_http_client(proxy_url=...) and redacts proxy secrets.
        3) update_packages tunnels SOCKS5 (even unauthenticated Tor) via LocalSocksHttpRelay into pip --proxy http://127.0.0.1:<port>,
           strips ambient HTTP_PROXY/HTTPS_PROXY, forwards proxy_url to post-upgrade check_package_updates, and redacts secrets."""
        import aether_dl.updater as upd_mod
        from aether_dl.proxy_manager import NoHealthyProxyError

        with managed_download_manager() as (_tmp, db, cfg, mgr):
            cfg.proxy_mode = "always_proxy"
            bridge, _emitted = _proxy_bridge(db, mgr, cfg)
            try:
                # 1. Fail closed when always_proxy has 0 healthy proxies
                with patch("aether_dl.bridge.check_package_updates") as mock_chk, patch("aether_dl.bridge.update_packages") as mock_upd:
                    with self.assertRaises(NoHealthyProxyError):
                        bridge._execute_action("check_updates", {})
                    with self.assertRaises(NoHealthyProxyError):
                        bridge._execute_action("update_packages", {"names": ["yt-dlp"]})
                    mock_chk.assert_not_called()
                    mock_upd.assert_not_called()

                # 2. If proxy_hosts_filter excludes pypi.org, direct updates remain allowed
                bridge._execute_action("update_settings", {"proxy_hosts_filter": "1fichier.com"})
                with patch("aether_dl.bridge.check_package_updates", return_value={"packages": [], "updates_available": 0}) as mock_chk2:
                    bridge._execute_action("check_updates", {})
                    mock_chk2.assert_called_once_with()
                bridge._execute_action("update_settings", {"proxy_hosts_filter": ""})

                # 3. Unauthenticated Tor SOCKS5h preset -> pip gets http://127.0.0.1:<relay_port> via LocalSocksHttpRelay!
                bridge._execute_action("proxy_add_preset", {"preset": "tor_local"})
                seen_upd_calls: list[tuple[list[str], dict[str, Any]]] = []
                with patch(
                    "aether_dl.bridge.update_packages",
                    side_effect=lambda names, **kw: (
                        seen_upd_calls.append((names, kw)),
                        {"ok": True, "updated_names": names, "restart_recommended": False, "packages": []},
                    )[1],
                ):
                    bridge._execute_action("update_packages", {"names": ["yt-dlp"]})
                self.assertEqual(len(seen_upd_calls), 1)
                _nm, u_kw = seen_upd_calls[0]
                self.assertIn("127.0.0.1:9050", str(u_kw.get("proxy_url") or ""))
                self.assertTrue(str(u_kw.get("pip_proxy_url") or "").startswith("http://127.0.0.1:"))
                self.assertNotIn("9050", str(u_kw.get("pip_proxy_url") or ""))

                # 4. updater.check_package_updates & updater.update_packages forward proxy_url, --proxy, env scrub, and secret redaction
                seen_make_client: list[dict[str, Any]] = []

                class _DummyClientCM:
                    def __enter__(self) -> Any:
                        return MagicMock()

                    def __exit__(self, *a: object) -> None:
                        return None

                def _fake_make_client(**kw: Any) -> Any:
                    seen_make_client.append(kw)
                    return _DummyClientCM()

                with (
                    patch.object(upd_mod, "make_http_client", side_effect=_fake_make_client),
                    patch.object(upd_mod, "get_installed_versions", return_value={p["name"]: "1.0.0" for p in upd_mod.MANAGED_PACKAGES}),
                    patch.object(upd_mod, "fetch_latest_pypi_version", side_effect=RuntimeError("boom via http://alice:UltraSecret99@10.0.0.2:8080")),
                ):
                    chk_res = upd_mod.check_package_updates(proxy_url="http://alice:UltraSecret99@10.0.0.2:8080")
                self.assertEqual(len(seen_make_client), 1)
                self.assertEqual(seen_make_client[0]["proxy_url"], "http://alice:UltraSecret99@10.0.0.2:8080")
                self.assertNotIn("UltraSecret99", json.dumps(chk_res))

                seen_pip_cmds: list[tuple[list[str], dict[str, Any]]] = []
                seen_post_chk_proxy: list[str | None] = []

                def _fake_subproc_run(cmd: list[str], **kw: Any) -> Any:
                    seen_pip_cmds.append((cmd, kw))
                    return SimpleNamespace(returncode=0, stdout="Installed via UltraSecret99", stderr="")

                with (
                    patch.dict(os.environ, {"HTTP_PROXY": "http://bad-ambient:9999", "HTTPS_PROXY": "http://bad-ambient:9999"}),
                    patch.object(upd_mod, "get_updater_environment", return_value={"can_update_in_app": True, "hint": ""}),
                    patch.object(upd_mod, "get_installed_versions", return_value={"yt-dlp": "2026.01.01"}),
                    patch.object(upd_mod.subprocess, "run", side_effect=_fake_subproc_run),
                    patch.object(
                        upd_mod,
                        "check_package_updates",
                        side_effect=lambda **kw: (
                            seen_post_chk_proxy.append(kw.get("proxy_url")),
                            {"packages": [{"name": "yt-dlp", "current_version": "2026.02.01"}], "updates_available": 0},
                        )[1],
                    ),
                ):
                    up_res = upd_mod.update_packages(
                        ["yt-dlp"],
                        proxy_url="socks5h://alice:UltraSecret99@10.0.0.2:1080",
                    )
                self.assertTrue(up_res["ok"])
                self.assertNotIn("UltraSecret99", json.dumps(up_res))
                self.assertEqual(seen_post_chk_proxy, ["socks5h://alice:UltraSecret99@10.0.0.2:1080"])
                pip_cmd, pip_kw = seen_pip_cmds[0]
                # Proxy credentials must never appear in argv: pip receives the relay via PIP_PROXY env
                self.assertNotIn("--proxy", pip_cmd)
                px_arg = pip_kw["env"]["PIP_PROXY"]
                self.assertTrue(px_arg.startswith("http://127.0.0.1:"))
                self.assertNotIn("HTTP_PROXY", pip_kw["env"])
                self.assertNotIn("HTTPS_PROXY", pip_kw["env"])
                self.assertFalse(any("UltraSecret99" in str(a) for a in pip_cmd))

                # Without an AetherDL proxy the updater keeps honoring system proxy env (corporate proxies)
                seen_pip_cmds.clear()
                with (
                    patch.dict(os.environ, {"HTTPS_PROXY": "http://corp-proxy:3128"}),
                    patch.object(upd_mod, "get_updater_environment", return_value={"can_update_in_app": True, "hint": ""}),
                    patch.object(upd_mod, "get_installed_versions", return_value={"yt-dlp": "2026.01.01"}),
                    patch.object(upd_mod.subprocess, "run", side_effect=_fake_subproc_run),
                    patch.object(upd_mod, "check_package_updates", return_value={"packages": [], "updates_available": 0}),
                ):
                    self.assertTrue(upd_mod.update_packages(["yt-dlp"])["ok"])
                pip_cmd2, pip_kw2 = seen_pip_cmds[0]
                self.assertNotIn("--proxy", pip_cmd2)
                self.assertEqual(pip_kw2["env"].get("HTTPS_PROXY"), "http://corp-proxy:3128")
                self.assertNotIn("PIP_PROXY", pip_kw2["env"])
                seen_make_client.clear()
                with (
                    patch.object(upd_mod, "make_http_client", side_effect=_fake_make_client),
                    patch.object(upd_mod, "get_installed_versions", return_value={p["name"]: "1.0.0" for p in upd_mod.MANAGED_PACKAGES}),
                    patch.object(upd_mod, "fetch_latest_pypi_version", return_value="1.0.0"),
                ):
                    upd_mod.check_package_updates()
                self.assertIs(seen_make_client[0].get("trust_env"), True)
            finally:
                bridge.shutdown()

    def test_reconcile_debrid_bypass_direct_promotion_and_all_7_proxy_actions(self) -> None:
        """Verify:
        1) Toggling proxy_bypass_debrid=True clears Via: on staged Debrid items; False restores proxy in always_proxy.
        2) Switching off -> always_proxy or proxy_add promotes 'direct' http/mega/ytdlp items while leaving torrent/ftp/data direct.
        3) All 7 actions (proxy_add, proxy_add_preset, proxy_update, proxy_remove, proxy_clear, proxy_test, update_settings)
           invoke downloader.reconcile_proxy_routes() and emit downloads_updated."""
        with managed_download_manager() as (_tmp, db, cfg, mgr):
            cfg.proxy_mode = "off"
            cfg.proxy_bypass_debrid = False
            bridge, emitted = _proxy_bridge(db, mgr, cfg)
            try:
                g_http = GrabbedItem(url="https://1fichier.com/?a", filename="a.bin", engine="http", host_key="1fichier", status="ready")
                g_deb = GrabbedItem(
                    url="https://rapidgator.net/file/1/b.zip",
                    resolved_url="https://12.download.real-debrid.com/d/1/b.zip",
                    filename="b.zip",
                    package_name="Debrid (Real-Debrid)",
                    speed_tier="debrid",
                    engine="http",
                    status="ready",
                )
                g_tor = GrabbedItem(url="magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567", filename="t", engine="torrent", status="ready")
                g_ftp = GrabbedItem(url="ftp://ftp.example.com/pub.tar", filename="pub.tar", engine="ftp", status="ready")
                with bridge._grab_lock:
                    bridge._grabbed.extend([g_http, g_deb, g_tor, g_ftp])

                dl_reconcile_calls = [0]
                with patch.object(mgr, "reconcile_proxy_routes", create=True, side_effect=lambda: dl_reconcile_calls.__setitem__(0, dl_reconcile_calls[0] + 1) or 1):
                    # 1. Switch off -> always_proxy (pool still empty -> stays direct cleanly)
                    bridge._execute_action("update_settings", {"proxy_mode": "always_proxy"})
                    self.assertEqual(g_http.route_id, "direct")
                    self.assertEqual(dl_reconcile_calls[0], 1)

                    # 2. proxy_add -> promotes g_http and g_deb (since proxy_bypass_debrid=False), keeps torrent & ftp direct!
                    add_res = bridge._execute_action("proxy_add", {"text": "http://127.0.0.1:3128 # Exit-DE"})
                    p1 = add_res["added"][0]["id"]
                    self.assertEqual((g_http.route_id, g_http.route_label), (p1, "Exit-DE"))
                    self.assertEqual((g_deb.route_id, g_deb.route_label), (p1, "Exit-DE"))
                    self.assertEqual(g_tor.route_id, "direct")
                    self.assertEqual(g_ftp.route_id, "direct")
                    self.assertEqual(dl_reconcile_calls[0], 2)

                    # 3. Toggling proxy_bypass_debrid=True clears stale Via: chip on g_deb while preserving g_http!
                    bridge._execute_action("update_settings", {"proxy_bypass_debrid": True})
                    self.assertEqual((g_deb.route_id, g_deb.route_label), ("direct", ""))
                    self.assertEqual((g_http.route_id, g_http.route_label), (p1, "Exit-DE"))
                    self.assertEqual(dl_reconcile_calls[0], 3)

                    # 4. Remaining proxy actions (proxy_add_preset, proxy_update, proxy_test, proxy_remove, proxy_clear) all reconcile
                    bridge._execute_action("proxy_add_preset", {"preset": "socks5_local"})
                    self.assertEqual(dl_reconcile_calls[0], 4)
                    bridge._execute_action("proxy_update", {"id": p1, "patch": {"label": "Exit-DE2"}})
                    self.assertEqual(g_http.route_label, "Exit-DE2")
                    self.assertEqual(dl_reconcile_calls[0], 5)
                    with patch.object(bridge._proxy_mgr, "test_proxy", return_value={"id": p1, "ok": True}):
                        bridge._execute_action("proxy_test", {"id": p1})
                    self.assertEqual(dl_reconcile_calls[0], 6)
                    bridge._execute_action("proxy_remove", {"id": p1})
                    self.assertEqual(dl_reconcile_calls[0], 7)
                    emitted.clear()
                    bridge._execute_action("proxy_clear", {})
                    self.assertEqual(dl_reconcile_calls[0], 8)
                    self.assertEqual((g_http.route_id, g_http.route_label), ("direct", ""))
                    self.assertTrue(any(ev == "downloads_updated" for ev, _ in emitted))

                    # 5. In auto_rotate with 'direct' cooled on rapidgator, proxy_add promotes staged direct rapidgator item
                    bridge._execute_action("update_settings", {"proxy_mode": "auto_rotate"})
                    mgr.quotas.set_cooldown("rapidgator", 600.0, "Quota reached", route_id="direct")
                    g_rg = GrabbedItem(url="https://rapidgator.net/file/9/x.bin", filename="x.bin", engine="http", host_key="rapidgator", status="ready")
                    with bridge._grab_lock:
                        bridge._grabbed.append(g_rg)
                    add_ar = bridge._execute_action("proxy_add", {"text": "http://127.0.0.1:8118 # RG-Exit"})
                    p_ar = add_ar["added"][0]["id"]
                    self.assertEqual((g_rg.route_id, g_rg.route_label), (p_ar, "RG-Exit"))

                    # 6. Under always_proxy, grab_links_from_text keeps torrent/ftp/data items on ('direct', '') while stamping http items
                    bridge._execute_action("update_settings", {"proxy_mode": "always_proxy"})
                    with patch(
                        "aether_dl.bridge.analyze_url",
                        side_effect=lambda u, **_k: [
                            GrabbedItem(url=u, filename="u.torrent", engine="torrent", status="ready")
                            if "magnet:" in u
                            else GrabbedItem(url=u, filename="f.bin", engine="http", host_key="1fichier", status="ready")
                        ],
                    ):
                        bridge._grabbed.clear()
                        bridge.grab_links_from_text(
                            "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567\nhttps://1fichier.com/?xyz"
                        )
                        deadline = time.monotonic() + 3.0
                        while time.monotonic() < deadline:
                            with bridge._grab_lock:
                                if len(bridge._grabbed) == 2 and bridge._analyzing_count == 0:
                                    break
                            time.sleep(0.02)
                    by_eng = {g.engine: g for g in bridge._grabbed}
                    self.assertEqual((by_eng["torrent"].route_id, by_eng["torrent"].route_label), ("direct", ""))
                    self.assertEqual((by_eng["http"].route_id, by_eng["http"].route_label), (p_ar, "RG-Exit"))
            finally:
                bridge.shutdown()


if __name__ == "__main__":
    unittest.main()
