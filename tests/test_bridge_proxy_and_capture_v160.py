# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Phase-2 tests for Bridge proxy/reconnect IPC, secret redaction, LinkGrabber route pinning,
browser capture route affinity, bounded on_capture_cooldown auto-rotation, and Debrid/Updater hardening."""

from __future__ import annotations

import http.server
import json
import os
import subprocess
import time
import unittest
from typing import Any
from unittest.mock import MagicMock, patch

import aether_dl.debrid as debrid_mod
import aether_dl.updater as updater_mod
from aether_dl.app_window import AetherWindow
from aether_dl.bridge import Bridge
from aether_dl.models import DownloadItem, GrabbedItem
from aether_dl.proxy_manager import NoHealthyProxyError
from tests.helpers import local_http_server, managed_download_manager


class BridgeProxyAndCaptureV160Tests(unittest.TestCase):
    def test_bridge_proxy_ipc_init_events_test_probe_and_secret_masking(self) -> None:
        """Verify init, proxy_list, proxy_add, proxy_add_preset, proxy_update, proxy_test,
        proxy_remove, proxy_clear, and reconnect_test never leak credentials in replies or events."""
        ip_body = b'{"ip": "203.0.113.77"}'

        class _IpEchoProxyHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(ip_body)))
                self.end_headers()
                self.wfile.write(ip_body)

        with (
            local_http_server(_IpEchoProxyHandler) as (_srv, proxy_port, probe_base),
            managed_download_manager() as (_tmp, db, cfg, mgr),
        ):
            win = MagicMock()
            win._view_lock = None
            win._pending_view = ""
            win._pending_toasts = []
            bridge = Bridge(win, db, mgr, cfg)
            emitted: list[tuple[str, Any]] = []
            bridge.emit_event = lambda name, data: emitted.append((name, data))  # type: ignore[method-assign]
            try:
                # 1. proxy_add imports authenticated proxies while stripping secrets from return & event payloads
                add_res = bridge._execute_action(
                    "proxy_add",
                    {
                        "text": (
                            f"http://127.0.0.1:{proxy_port} # LocalProbe\n"
                            "socks5h://alice:TopSecret#42@198.51.100.9:1080 # SecretAuth\n"
                        )
                    },
                )
                self.assertEqual(len(add_res["proxies"]), 2)
                self.assertEqual(len(add_res["added"]), 2)
                self.assertEqual(add_res["summary"]["total_proxies"], 2)
                self.assertNotIn("TopSecret", json.dumps(add_res))
                self.assertTrue(any(ev == "proxies_updated" for ev, _ in emitted))
                for ev, payload in emitted:
                    self.assertNotIn("TopSecret", json.dumps(payload), f"Leaked secret in {ev}")

                # 2. init payload includes proxies & proxy_summary with zero credentials
                with (
                    patch("aether_dl.bridge.detect_torrent_engines", return_value={"active_engine": "aria2c", "engines": []}),
                    patch("aether_dl.bridge.get_engine_status", return_value={}),
                    patch("aether_dl.bridge.detect_capture_browsers", return_value={"active_browser": "webkit", "browsers": []}),
                    patch("aether_dl.bridge.get_installed_versions", return_value={}),
                ):
                    init_payload = bridge._build_init_payload()
                self.assertEqual(len(init_payload["proxies"]), 2)
                self.assertEqual(init_payload["proxy_summary"]["total_proxies"], 2)
                self.assertNotIn("TopSecret", json.dumps(init_payload))

                # 3. proxy_add_preset + proxy_update + proxy_list
                preset_res = bridge._execute_action("proxy_add_preset", {"preset": "tor_local"})
                self.assertEqual(len(preset_res["proxies"]), 3)

                auth_id = next(p["id"] for p in preset_res["proxies"] if p["host"] == "198.51.100.9")
                upd_res = bridge._execute_action(
                    "proxy_update",
                    {"id": auth_id, "patch": {"enabled": False, "label": "http://u:LeakedPw@1.2.3.4:80 EU Node"}},
                )
                upd_row = next(p for p in upd_res["proxies"] if p["id"] == auth_id)
                self.assertFalse(upd_row["enabled"])
                self.assertNotIn("LeakedPw", upd_row["label"])

                # 4. proxy_test against live local HTTP proxy server (single proxy + test_all_proxies)
                probe_id = next(p["id"] for p in upd_res["proxies"] if p["port"] == proxy_port)
                pm_inst = bridge._proxy_mgr
                orig_test_proxy = pm_inst.test_proxy
                orig_test_all = pm_inst.test_all_proxies
                with (
                    patch.object(pm_inst, "test_proxy", side_effect=lambda pid, *a, **kw: orig_test_proxy(pid, probe_url=f"{probe_base}/ip")),
                    patch.object(pm_inst, "test_all_proxies", side_effect=lambda *a, **kw: orig_test_all(probe_url=f"{probe_base}/ip")),
                ):
                    test_res = bridge._execute_action("proxy_test", {"id": probe_id})
                    test_all_res = bridge._execute_action("proxy_test", {})
                self.assertEqual(len(test_res["results"]), 1)
                self.assertTrue(test_res["results"][0]["ok"])
                self.assertEqual(test_res["results"][0]["ip"], "203.0.113.77")
                self.assertGreaterEqual(len(test_all_res["results"]), 1)

                # 5. update_settings on proxy_mode emits proxies_updated with new mode
                emitted.clear()
                set_res = bridge._execute_action("update_settings", {"proxy_mode": "always_proxy"})
                self.assertEqual(set_res["proxy_summary"]["mode"], "always_proxy")
                self.assertTrue(any(ev == "proxies_updated" and d["summary"]["mode"] == "always_proxy" for ev, d in emitted))

                # 6. proxy_remove & proxy_clear
                rm_res = bridge._execute_action("proxy_remove", {"id": auth_id})
                self.assertEqual(len(rm_res["proxies"]), 2)
                clr_res = bridge._execute_action("proxy_clear", {})
                self.assertEqual(clr_res["proxies"], [])
                self.assertEqual(clr_res["summary"]["total_proxies"], 0)

                # 7. reconnect_test invokes downloader.test_reconnect (redacting secrets) or returns clean fallback
                with patch.object(
                    mgr,
                    "test_reconnect",
                    create=True,
                    return_value={"ok": True, "old_ip": "1.1.1.1", "new_ip": "2.2.2.2", "message": "Rotated via http://u:SecPw@gw:80"},
                ):
                    rc_ok = bridge._execute_action("reconnect_test", {})
                self.assertTrue(rc_ok["ok"])
                self.assertNotIn("SecPw", rc_ok["message"])
            finally:
                bridge.shutdown()

    def test_linkgrabber_route_pinning_proxy_forwarding_debrid_bypass_and_error_redaction(self) -> None:
        """LinkGrabber passes proxy_url into analyze_url, stamps route_id/route_label onto GrabbedItem
        and DownloadItem, forces Debrid items to 'direct' when proxy_bypass_debrid=True, and redacts errors."""
        with managed_download_manager() as (tmp, db, cfg, mgr):
            cfg.proxy_mode = "always_proxy"
            cfg.proxy_bypass_debrid = True
            win = MagicMock()
            win._view_lock = None
            bridge = Bridge(win, db, mgr, cfg)
            try:
                added = bridge._proxy_mgr.add_proxies("socks5h://bob:MyProxyPass@198.51.100.25:1080 # NL-Exit")[0]
                px_id = added["id"]
                seen_proxy_urls: list[str | None] = []

                def _fake_analyze(url: str, **kw: Any) -> list[GrabbedItem]:
                    seen_proxy_urls.append(kw.get("proxy_url"))
                    if "debrid-case" in url:
                        return [
                            GrabbedItem(
                                url=url,
                                resolved_url="https://12.download.real-debrid.com/d/1/file.zip",
                                filename="debrid_file.zip",
                                package_name="Debrid (Real-Debrid)",
                                speed_tier="debrid",
                                status="ready",
                            )
                        ]
                    if "explode" in url:
                        raise RuntimeError("Proxy tunnel failed for socks5h://bob:MyProxyPass@198.51.100.25:1080")
                    return [
                        GrabbedItem(
                            url=url,
                            resolved_url="https://a-1.1fichier.com/c999",
                            filename="clean_pack.rar",
                            host_key="1fichier",
                            status="ready",
                        )
                    ]

                with patch("aether_dl.bridge.analyze_url", side_effect=_fake_analyze):
                    bridge.grab_links_from_text(
                        "https://1fichier.com/?file1\nhttps://1fichier.com/?debrid-case\nhttps://1fichier.com/?explode",
                        source="manual",
                        default_save_dir=str(tmp),
                    )
                    deadline = time.monotonic() + 3.0
                    while time.monotonic() < deadline and bridge._analyzing_count > 0:
                        time.sleep(0.02)

                self.assertEqual(len(seen_proxy_urls), 3)
                for pu in seen_proxy_urls:
                    self.assertEqual(pu, "socks5h://bob:MyProxyPass@198.51.100.25:1080")

                with bridge._grab_lock:
                    by_url = {g.url: g for g in bridge._grabbed}

                # Normal proxied item carries route_id & redacted route_label
                g_norm = by_url["https://1fichier.com/?file1"]
                self.assertEqual(g_norm.route_id, px_id)
                self.assertEqual(g_norm.route_label, "NL-Exit")
                self.assertNotIn("MyProxyPass", json.dumps(g_norm.to_dict(for_ui=True)))

                # Debrid-resolved item resets to direct because proxy_bypass_debrid=True
                g_deb = by_url["https://1fichier.com/?debrid-case"]
                self.assertEqual(g_deb.route_id, "direct")
                self.assertEqual(g_deb.route_label, "")

                # Exploding item redacts proxy password from error text
                g_err = by_url["https://1fichier.com/?explode"]
                self.assertEqual(g_err.status, "error")
                self.assertNotIn("MyProxyPass", g_err.error)

                # Starting grabbed items propagates route_id & route_label onto DownloadItem
                enqueued: list[DownloadItem] = []
                with patch.object(mgr, "enqueue_items", side_effect=lambda items: enqueued.extend(items)):
                    started = bridge.start_grabbed_items([g_norm.id, g_deb.id])
                self.assertEqual(started, 2)
                dl_by_name = {d.filename: d for d in enqueued}
                self.assertEqual(dl_by_name["clean_pack.rar"].route_id, px_id)
                self.assertEqual(dl_by_name["clean_pack.rar"].route_label, "NL-Exit")
                self.assertEqual(dl_by_name["debrid_file.zip"].route_id, "direct")
                self.assertEqual(dl_by_name["debrid_file.zip"].route_label, "")
            finally:
                bridge.shutdown()

    def test_capture_open_affinity_and_bounded_on_capture_cooldown_rotation(self) -> None:
        """Verify capture_open_url & AetherWindow.open_capture_window pass route_spec + SOCKS5 relay endpoint,
        and Bridge.on_capture_cooldown records per-route cooldowns and auto-rotates at most 3 times."""
        with managed_download_manager() as (tmp, db, cfg, mgr):
            cfg.proxy_mode = "always_proxy"
            cfg.proxy_capture_affinity = True
            win = MagicMock()
            win._view_lock = None
            bridge = Bridge(win, db, mgr, cfg)
            emitted: list[tuple[str, Any]] = []
            bridge.emit_event = lambda name, data: emitted.append((name, data))  # type: ignore[method-assign]
            scheduled_idle: list[Any] = []
            try:
                added = bridge._proxy_mgr.add_proxies(
                    "\n".join(
                        [
                            "socks5h://u1:Secret1@127.0.0.1:1081 # Node-1",
                            "http://127.0.0.1:8082 # Node-2",
                            "http://127.0.0.1:8083 # Node-3",
                            "http://127.0.0.1:8084 # Node-4",
                            "http://127.0.0.1:8085 # Node-5",
                        ]
                    )
                )
                p_ids = [p["id"] for p in added]

                staged_card = GrabbedItem(
                    id="cap-card-1",
                    url="https://rapidgator.net/file/999/archive.rar",
                    filename="archive.rar",
                    save_dir=str(tmp),
                    status="error",
                    error="Human check",
                    can_open_browser=True,
                    route_id=p_ids[0],
                    route_label="Node-1",
                )
                with bridge._grab_lock:
                    bridge._grabbed = [staged_card]

                # 1. capture_open_url honors card's route_id (Node-1) and spins up local SOCKS5-HTTP relay endpoint
                with patch("aether_dl.bridge.GLib.idle_add", side_effect=lambda fn, *a: (scheduled_idle.append(fn), fn(*a))[0]):
                    bridge.handle_message(
                        json.dumps(
                            {
                                "reqId": "r-cap-1",
                                "action": "capture_open_url",
                                "payload": {
                                    "url": staged_card.url,
                                    "grabbed_id": staged_card.id,
                                    "save_dir": str(tmp),
                                },
                            }
                        )
                    )
                win.open_capture_window.assert_called_once()
                open_kw = win.open_capture_window.call_args.kwargs
                self.assertEqual(open_kw["route_spec"].route_id, p_ids[0])
                self.assertIsNotNone(open_kw["chromium_proxy_endpoint"])
                self.assertTrue(open_kw["chromium_proxy_endpoint"][0].startswith("http://127.0.0.1:"))

                # Also verify AetherWindow.open_capture_window forwards route_spec & endpoint to capture_manager.open_url
                fake_aw = AetherWindow.__new__(AetherWindow)
                fake_aw.settings = cfg
                fake_aw.bridge = bridge
                fake_aw.capture_manager = MagicMock()
                AetherWindow.open_capture_window(
                    fake_aw,
                    staged_card.url,
                    save_dir=str(tmp),
                    grabbed_id=staged_card.id,
                    route_spec=open_kw["route_spec"],
                    chromium_proxy_endpoint=open_kw["chromium_proxy_endpoint"],
                )
                fake_aw.capture_manager.open_url.assert_called_once()
                self.assertEqual(fake_aw.capture_manager.open_url.call_args.kwargs["route_spec"].route_id, p_ids[0])

                # 2. Bounded on_capture_cooldown: 5 proxies exist, MUST rotate on #1, #2, #3 and STOP on #4!
                win.open_capture_window.reset_mock()
                win.capture_manager = MagicMock()
                active_route_id = p_ids[0]
                reopened_routes: list[str] = []

                def _track_reopen(*_a: Any, **kw: Any) -> None:
                    reopened_routes.append(kw["route_spec"].route_id)

                win.open_capture_window.side_effect = _track_reopen

                with patch("aether_dl.bridge.GLib.idle_add", side_effect=lambda fn, *a: fn(*a)):
                    for step in range(4):
                        snap = {
                            "orig_url": staged_card.url,
                            "current_url": staged_card.url,
                            "save_dir": str(tmp),
                            "grabbed_id": staged_card.id,
                            "replace_download_id": "",
                            "route_id": active_route_id,
                            "route_label": f"Node-{step + 1}",
                            "session_seq": step + 1,
                        }
                        bridge.on_capture_cooldown(
                            snap,
                            "rapidgator",
                            2400,
                            "Delay between free downloads. Try again in 40 minutes.",
                        )
                        # Confirm per-route cooldown was recorded in QuotaTracker
                        self.assertGreater(
                            mgr.quotas.get_active_cooldown("rapidgator", active_route_id),
                            time.time(),
                        )
                        if step < 3:
                            self.assertEqual(len(reopened_routes), step + 1)
                            active_route_id = reopened_routes[-1]
                        else:
                            # 4th cooldown hits the <= 3 rotation cap: does NOT reopen, closes window instead!
                            self.assertEqual(len(reopened_routes), 3)
                            win.capture_manager.close_window.assert_called_once_with(force=False)

                self.assertEqual(len(set(reopened_routes)), 3)
                self.assertNotIn(p_ids[0], reopened_routes)
                for _ev, pl in emitted:
                    self.assertNotIn("Secret1", json.dumps(pl))
            finally:
                bridge.shutdown()

    def test_debrid_trust_env_false_isolation_and_updater_secret_redaction(self) -> None:
        """Debrid clients enforce trust_env=False so poisoned HTTP_PROXY env vars never trigger multi-IP bans,
        and updater redacts embedded credentials from check/pip errors."""
        captured_client_kwargs: list[dict[str, Any]] = []
        fake_resp = MagicMock(status_code=200)
        fake_resp.json.return_value = {"username": "tester", "type": "premium"}
        fake_http_cli = MagicMock()
        fake_http_cli.__enter__.return_value = fake_http_cli
        fake_http_cli.__exit__.return_value = None
        fake_http_cli.get.return_value = fake_resp

        def _spy_client(*_a: Any, **kw: Any) -> Any:
            captured_client_kwargs.append(kw)
            return fake_http_cli

        with (
            patch.dict(os.environ, {"HTTPS_PROXY": "http://evil:LeakPw@127.0.0.1:9", "HTTP_PROXY": "http://127.0.0.1:9"}),
            patch("aether_dl.debrid.httpx.Client", side_effect=_spy_client),
        ):
            res = debrid_mod.test_account("realdebrid", "RD_SECRET_TOKEN")
            self.assertTrue(res["ok"])
            self.assertEqual(len(captured_client_kwargs), 1)
            self.assertIs(captured_client_kwargs[0].get("trust_env"), False)
            self.assertNotIn("proxy", captured_client_kwargs[0])

            # Explicit proxy_url (when proxy_bypass_debrid=False) passes normalized proxy + trust_env=False
            captured_client_kwargs.clear()
            debrid_mod.test_account("realdebrid", "RD_SECRET_TOKEN", proxy_url="socks5://127.0.0.1:1080")
            self.assertIs(captured_client_kwargs[0].get("trust_env"), False)
            self.assertEqual(captured_client_kwargs[0].get("proxy"), "socks5h://127.0.0.1:1080")

        # Updater redacts embedded user:pass@ credentials from check_package_updates and update_packages errors
        def _failing_fetch(_pkg: str) -> str:
            raise RuntimeError("Failed GET https://corpuser:CorpSecret99@pypi.internal/simple/yt-dlp/")

        with patch("aether_dl.updater.get_installed_versions", return_value={"yt-dlp": "2026.01.01"}):
            chk = updater_mod.check_package_updates(fetch_fn=_failing_fetch)
        self.assertNotIn("CorpSecret99", json.dumps(chk))

        fake_proc = subprocess.CompletedProcess(
            args=["pip"],
            returncode=1,
            stdout="",
            stderr="ERROR: Could not connect to proxy http://pipuser:PipSecret77@10.0.0.5:3128",
        )
        with (
            patch("aether_dl.updater.get_updater_environment", return_value={"can_update_in_app": True, "hint": ""}),
            patch("aether_dl.updater.get_installed_versions", return_value={"yt-dlp": "2026.01.01"}),
            patch("aether_dl.updater.subprocess.run", return_value=fake_proc),
        ):
            upd_err = updater_mod.update_packages(["yt-dlp"])
        self.assertFalse(upd_err["ok"])
        self.assertNotIn("PipSecret77", json.dumps(upd_err))

    def test_no_healthy_proxy_handling_hybrid_debrid_bypass_db_redaction_and_earliest_cooldown(self) -> None:
        """Regression tests for #25:
        1. capture_open_url, _auto_open_capture_if_idle, and AetherWindow.open_capture_window handle NoHealthyProxyError cleanly.
        2. _analyze_one unlocks hybrid hosts (1fichier/mega) via Debrid on Direct under always_proxy + NoHealthyProxyError.
        3. _redact_bridge_error scrubs raw DB-stored passwords even without user:pass@ syntax or pm.redact_error.
        4. on_capture_cooldown sets DownloadItem.host_key and earliest candidate route quota_reset_at on exhaustion."""
        with managed_download_manager() as (tmp, db, cfg, mgr):
            cfg.proxy_mode = "always_proxy"
            cfg.proxy_bypass_debrid = True
            cfg.proxy_capture_affinity = True
            cfg.debrid_provider = "realdebrid"
            cfg.debrid_api_key = "RD_LIVE_KEY"

            win = MagicMock()
            win._view_lock = None
            win.capture_manager = MagicMock()
            win.capture_manager.is_window_open.return_value = False
            bridge = Bridge(win, db, mgr, cfg)
            emitted: list[tuple[str, Any]] = []
            replies: list[tuple[str | None, bool, Any, str | None]] = []
            bridge.emit_event = lambda name, data: emitted.append((name, data))  # type: ignore[method-assign]
            bridge._reply = lambda rid, ok, data=None, error=None: replies.append((rid, ok, data, error))  # type: ignore[method-assign]
            try:
                # 1. Raw DB password redaction without user:pass@ URL syntax (even if _proxy_mgr lacks redact_error)
                bridge._proxy_mgr.add_proxies("socks5h://u_db:BareDbPassword!2026@198.51.100.88:1080 # RawPwNode")
                scrubbed = bridge._redact_bridge_error("Auth handshake rejected token BareDbPassword!2026 on upstream")
                self.assertNotIn("BareDbPassword!2026", scrubbed)
                self.assertIn("[REDACTED]", scrubbed)

                # 2. Unhandled NoHealthyProxyError guards across capture_open_url, _auto_open_capture_if_idle, and open_capture_window
                nhp_msg = "All proxies down (last password BareDbPassword!2026)"
                with patch.object(bridge._proxy_mgr, "select_route", side_effect=NoHealthyProxyError(nhp_msg)):
                    # 2a. capture_open_url settles Promise with ok=False and redacted error
                    replies.clear()
                    bridge.handle_message(
                        json.dumps(
                            {
                                "reqId": "req-nhp-cap",
                                "action": "capture_open_url",
                                "payload": {"url": "https://rapidgator.net/file/123/test.bin", "save_dir": str(tmp)},
                            }
                        )
                    )
                    self.assertEqual(len(replies), 1)
                    self.assertEqual(replies[0][0], "req-nhp-cap")
                    self.assertFalse(replies[0][1])
                    self.assertNotIn("BareDbPassword!2026", str(replies[0][3]))
                    win.open_capture_window.assert_not_called()

                    # 2b. _auto_open_capture_if_idle emits redacted warning toast instead of raising
                    emitted.clear()
                    bridge._auto_open_capture_if_idle(
                        "https://rapidgator.net/file/123/test.bin",
                        str(tmp),
                        "grab-1",
                        "Human check",
                    )
                    win.capture_manager.open_url.assert_not_called()
                    self.assertTrue(
                        any(
                            ev == "toast"
                            and d.get("type") == "warning"
                            and "BareDbPassword!2026" not in json.dumps(d)
                            for ev, d in emitted
                        )
                    )

                    # 2c. AetherWindow.open_capture_window catches NoHealthyProxyError and emits redacted warning toast
                    emitted.clear()
                    fake_aw = AetherWindow.__new__(AetherWindow)
                    fake_aw.settings = cfg
                    fake_aw.bridge = bridge
                    fake_aw.capture_manager = MagicMock()
                    AetherWindow.open_capture_window(
                        fake_aw,
                        "https://rapidgator.net/file/123/test.bin",
                        save_dir=str(tmp),
                    )
                    fake_aw.capture_manager.open_url.assert_not_called()
                    self.assertTrue(
                        any(
                            ev == "toast"
                            and d.get("type") == "warning"
                            and "BareDbPassword!2026" not in json.dumps(d)
                            for ev, d in emitted
                        )
                    )

                # 3. Hybrid host (1fichier.com) Debrid unrestriction on Direct when select_route raises NoHealthyProxyError
                seen_analyze_calls: list[tuple[str, Any]] = []

                def _fake_hybrid_analyze(url: str, **kw: Any) -> list[GrabbedItem]:
                    seen_analyze_calls.append((url, kw.get("proxy_url")))
                    if "debrid-ok" in url:
                        return [
                            GrabbedItem(
                                url=url,
                                resolved_url="https://99.download.real-debrid.com/d/abc/hybrid.mkv",
                                filename="hybrid.mkv",
                                package_name="Debrid (Real-Debrid)",
                                speed_tier="debrid",
                                status="ready",
                            )
                        ]
                    if "mixed-pack" in url:
                        return [
                            GrabbedItem(
                                url=f"{url}#1",
                                resolved_url="https://99.download.real-debrid.com/d/abc/part1.mkv",
                                filename="part1.mkv",
                                speed_tier="debrid",
                                status="ready",
                            ),
                            GrabbedItem(
                                url=f"{url}#2",
                                resolved_url="https://1fichier.com/direct/part2.mkv",
                                filename="part2.mkv",
                                host_key="1fichier",
                                status="ready",
                            ),
                        ]
                    return [
                        GrabbedItem(
                            url=url,
                            resolved_url="https://1fichier.com/direct/free_only.bin",
                            filename="free_only.bin",
                            host_key="1fichier",
                            status="ready",
                        )
                    ]

                with (
                    patch.object(bridge._proxy_mgr, "select_route", side_effect=NoHealthyProxyError(nhp_msg)),
                    patch("aether_dl.bridge.analyze_url", side_effect=_fake_hybrid_analyze),
                ):
                    bridge.grab_links_from_text(
                        "\n".join(
                            [
                                "https://1fichier.com/?debrid-ok",
                                "https://1fichier.com/?mixed-pack",
                                "https://1fichier.com/?no-debrid",
                            ]
                        ),
                        source="manual",
                        default_save_dir=str(tmp),
                    )
                    deadline = time.monotonic() + 3.0
                    while time.monotonic() < deadline and bridge._analyzing_count > 0:
                        time.sleep(0.02)

                self.assertEqual(len(seen_analyze_calls), 3)
                for _u, pu in seen_analyze_calls:
                    self.assertIsNone(pu)

                with bridge._grab_lock:
                    grab_by_url = {g.url: g for g in bridge._grabbed}

                g_ok = grab_by_url["https://1fichier.com/?debrid-ok"]
                self.assertEqual(g_ok.status, "ready")
                self.assertEqual(g_ok.route_id, "direct")
                self.assertEqual(g_ok.route_label, "")

                g_mix_deb = grab_by_url["https://1fichier.com/?mixed-pack#1"]
                self.assertEqual(g_mix_deb.status, "ready")
                self.assertEqual(g_mix_deb.route_id, "direct")

                g_mix_non = grab_by_url["https://1fichier.com/?mixed-pack#2"]
                self.assertEqual(g_mix_non.status, "error")
                self.assertFalse(g_mix_non.selected)
                self.assertNotIn("BareDbPassword!2026", g_mix_non.error)

                g_nodeb = grab_by_url["https://1fichier.com/?no-debrid"]
                self.assertEqual(g_nodeb.status, "error")
                self.assertNotIn("BareDbPassword!2026", g_nodeb.error)

                # 4. on_capture_cooldown stamps md.host_key and earliest candidate route quota_reset_at on exhaustion
                bridge._proxy_mgr.clear_proxies()
                four_proxies = bridge._proxy_mgr.add_proxies(
                    "\n".join(
                        [
                            "http://127.0.0.1:9101 # P1",
                            "http://127.0.0.1:9102 # P2",
                            "http://127.0.0.1:9103 # P3",
                            "http://127.0.0.1:9104 # P4",
                        ]
                    )
                )
                four_ids = [p["id"] for p in four_proxies]
                recap_dl = DownloadItem(
                    id="dl-recap-1",
                    url="https://rapidgator.net/file/777/pkg.rar",
                    filename="pkg.rar",
                    save_dir=str(tmp),
                    engine="webkit",
                    host_key="",
                    status="paused",
                )
                db.upsert_download(recap_dl)
                with mgr._lock:
                    mgr._items[recap_dl.id] = recap_dl

                cur_rid = four_ids[0]
                waits = [180, 900, 1800, 3600]  # First route expires in 3m, 4th route in 60m!

                def _capture_next_route(*_a: Any, **kw: Any) -> None:
                    nonlocal cur_rid
                    cur_rid = kw["route_spec"].route_id

                win.open_capture_window.reset_mock()
                win.open_capture_window.side_effect = _capture_next_route
                with patch("aether_dl.bridge.GLib.idle_add", side_effect=lambda fn, *a: fn(*a)):
                    for idx, w_sec in enumerate(waits):
                        bridge.on_capture_cooldown(
                            {
                                "orig_url": recap_dl.url,
                                "current_url": recap_dl.url,
                                "save_dir": str(tmp),
                                "grabbed_id": "",
                                "replace_download_id": recap_dl.id,
                                "route_id": cur_rid,
                                "session_seq": idx + 1,
                            },
                            "rapidgator",
                            w_sec,
                            f"Wait {w_sec}s",
                        )

                with mgr._lock:
                    updated_dl = mgr._items[recap_dl.id]
                    self.assertEqual(updated_dl.host_key, "rapidgator")
                    # Must reflect P1's ~180s earliest reset_at, NOT P4's 3600s reset_at!
                    self.assertGreater(updated_dl.quota_reset_at, time.time() + 60.0)
                    self.assertLess(updated_dl.quota_reset_at, time.time() + 350.0)

                # 5. qc-backend #35 seams:
                # 5a. is_debrid_supported_host forwards proxy_url to get_provider_domains
                with patch("aether_dl.debrid.get_provider_domains", return_value=frozenset({"1fichier.com"})) as mock_doms:
                    sup = debrid_mod.is_debrid_supported_host(
                        "https://1fichier.com/?xyz",
                        "realdebrid",
                        "RD_LIVE_KEY",
                        proxy_url="socks5h://127.0.0.1:1080",
                    )
                self.assertTrue(sup)
                mock_doms.assert_called_once_with("realdebrid", "RD_LIVE_KEY", proxy_url="socks5h://127.0.0.1:1080")

                # 5b. bridge analyze_one forwards proxy_bypass_debrid=False (and falls back on narrower analyze_url mocks)
                cfg.proxy_bypass_debrid = False
                seen_bypass_flags: list[Any] = []

                def _spy_analyze_bypass(url: str, **kw: Any) -> list[GrabbedItem]:
                    seen_bypass_flags.append((kw.get("proxy_url"), kw.get("proxy_bypass_debrid")))
                    return [GrabbedItem(url=url, resolved_url=url, filename="t.bin", status="ready")]

                with patch("aether_dl.bridge.analyze_url", side_effect=_spy_analyze_bypass):
                    bridge.grab_links_from_text("https://1fichier.com/?bypass_false_check", source="manual", default_save_dir=str(tmp))
                    deadline = time.monotonic() + 3.0
                    while time.monotonic() < deadline and bridge._analyzing_count > 0:
                        time.sleep(0.02)

                self.assertEqual(len(seen_bypass_flags), 1)
                self.assertTrue(str(seen_bypass_flags[0][0] or "").startswith("http://127.0.0.1:"))
                self.assertIs(seen_bypass_flags[0][1], False)

                # Narrower v1.5 mock accepting (url, **v15_kwargs) without proxy_bypass_debrid still receives proxy_url!
                seen_narrow_proxy: list[str | None] = []

                def _narrow_analyze(
                    url: str,
                    deep_page_scan: bool = True,
                    default_quality: str = "best",
                    cookies_browser: str = "none",
                    cookies_file: str = "",
                    debrid_provider: str = "none",
                    debrid_api_key: str = "",
                    *,
                    proxy_url: str | None = None,
                ) -> list[GrabbedItem]:
                    seen_narrow_proxy.append(proxy_url)
                    return [GrabbedItem(url=url, resolved_url=url, filename="n.bin", status="ready")]

                with patch("aether_dl.bridge.analyze_url", side_effect=_narrow_analyze):
                    bridge.grab_links_from_text("https://1fichier.com/?narrow_sig_check", source="manual", default_save_dir=str(tmp))
                    deadline = time.monotonic() + 3.0
                    while time.monotonic() < deadline and bridge._analyzing_count > 0:
                        time.sleep(0.02)
                self.assertEqual(len(seen_narrow_proxy), 1)
                self.assertTrue(str(seen_narrow_proxy[0] or "").startswith("http://127.0.0.1:"))

                # 5c. debrid_test with proxy_bypass_debrid=False + NoHealthyProxyError returns clean redacted {ok: False}
                bridge._proxy_mgr.add_proxies("socks5h://u_deb:DebSecretPw!88@198.51.100.77:1080 # DebNode")
                with patch.object(
                    bridge._proxy_mgr,
                    "select_route",
                    side_effect=NoHealthyProxyError("No healthy proxy (DebSecretPw!88)"),
                ):
                    deb_res = bridge._execute_action("debrid_test", {"provider": "realdebrid", "api_key": "RD_KEY"})
                self.assertFalse(deb_res["ok"])
                self.assertNotIn("DebSecretPw!88", deb_res["message"])
                self.assertIn("[REDACTED]", deb_res["message"])

                # 5d. ChromiumCaptureManager._resolve_proxy_manager finds bridge.downloader.proxies fallback
                from aether_dl.web_capture import ChromiumCaptureManager

                stub_bridge = MagicMock(spec=[])
                stub_dl = MagicMock(spec=[])
                stub_dl.proxies = mgr.proxies
                stub_bridge.downloader = stub_dl
                ccm = ChromiumCaptureManager(stub_bridge)
                self.assertIs(ccm._resolve_proxy_manager(None), mgr.proxies)
            finally:
                bridge.shutdown()


if __name__ == "__main__":
    unittest.main()
