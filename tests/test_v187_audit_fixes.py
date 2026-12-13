# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Targeted v1.8.7 regression tests covering the single-pass whole-codebase review fixes."""

from __future__ import annotations

import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from aether_dl.capture.chromium_manager import ChromiumCaptureManager
from aether_dl.database import Database
from aether_dl.fs_io import _safe_rmtree
from aether_dl.link_analyzer import _extract_static_query_redirect, _safe_url_hostname, unwrap_static_redirects
from aether_dl.models import DownloadItem
from aether_dl.quotas import is_ip_scoped_quota_host
from tests.test_capture_flow import _eval_flow_probe


class AuditFixesV187Tests(unittest.TestCase):
    def test_corrupt_or_non_list_chunks_json_resets_downloaded_bytes(self) -> None:
        """Corrupted or non-list chunks_json in SQLite must zero downloaded_bytes so preallocated parts cannot finish."""
        with tempfile.TemporaryDirectory() as td:
            db = Database(Path(td) / "test.db")
            try:
                it1 = DownloadItem(
                    url="https://example.com/a.bin",
                    resolved_url="https://example.com/a.bin",
                    filename="a.bin",
                    save_dir=td,
                    total_bytes=1024 * 1024,
                    downloaded_bytes=512 * 1024,
                    supports_range=True,
                    status="paused",
                )
                it2 = DownloadItem(
                    url="https://example.com/b.bin",
                    resolved_url="https://example.com/b.bin",
                    filename="b.bin",
                    save_dir=td,
                    total_bytes=1024 * 1024,
                    downloaded_bytes=512 * 1024,
                    supports_range=True,
                    status="paused",
                )
                db.upsert_download(it1)
                db.upsert_download(it2)
                with db._lock:
                    db._conn.execute("UPDATE downloads SET chunks_json = ? WHERE id = ?", ('[{"id":0', it1.id))
                    db._conn.execute("UPDATE downloads SET chunks_json = ? WHERE id = ?", ("{}", it2.id))
                    db._conn.commit()
                loaded = {d.id: d for d in db.get_all_downloads()}
                self.assertEqual(loaded[it1.id].chunks, [])
                self.assertEqual(loaded[it1.id].downloaded_bytes, 0)
                self.assertEqual(loaded[it2.id].chunks, [])
                self.assertEqual(loaded[it2.id].downloaded_bytes, 0)
            finally:
                db.close()

    @unittest.skipIf(sys.platform == "win32", "POSIX directory mode bits")
    def test_safe_rmtree_removes_readonly_0500_directories(self) -> None:
        """_safe_rmtree must remove trees containing 0o500 read-only directories and 0o400 files."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "ro_tree"
            sub = root / "nested"
            sub.mkdir(parents=True)
            f = sub / "artifact.txt"
            f.write_text("locked", encoding="utf-8")
            os.chmod(f, stat.S_IRUSR)
            os.chmod(sub, stat.S_IRUSR | stat.S_IXUSR)
            os.chmod(root, stat.S_IRUSR | stat.S_IXUSR)
            try:
                _safe_rmtree(root)
                self.assertFalse(root.exists())
            finally:
                # Guarantee tempdir cleanup even if assertion fails
                for p in (root, sub, f):
                    if p.exists():
                        os.chmod(p, 0o700)

    def test_is_ip_scoped_quota_host_uses_url_when_host_key_is_unmapped_cdn(self) -> None:
        """Global-cap host URL must stay non-IP-scoped even when host_key is an unmapped CDN hostname."""
        self.assertFalse(
            is_ip_scoped_quota_host(
                "doc-0s-2k-docs.googleusercontent.com",
                "https://drive.google.com/file/d/1234567890/view",
            )
        )

    def test_google_url_q_static_redirect_and_safe_hostname_credentials_ipv6(self) -> None:
        """google.com/url?q=... unwraps cleanly; _safe_url_hostname strips user:pass@ and handles IPv6 literals."""
        gurl = "https://www.google.com/url?q=https%3A%2F%2Fexample.com%2Frelease.zip&sa=D"
        self.assertEqual(_extract_static_query_redirect(gurl), "https://example.com/release.zip")
        self.assertEqual(unwrap_static_redirects(gurl), "https://example.com/release.zip")
        self.assertEqual(_safe_url_hostname("https://alice:s3cr3t@files.example.com:8443/dir/"), "files.example.com")
        self.assertEqual(_safe_url_hostname("http://[2001:db8::1]:8080/file.bin"), "2001:db8::1")

    def test_chromium_target_destroyed_promotes_surviving_step2_tab(self) -> None:
        """Closing Step-1 primary tab while an allowed Step-2 tab is open must promote Step-2 instead of closing Chromium."""
        bridge = MagicMock()
        cm = ChromiumCaptureManager(bridge)
        cm._primary_target_id = "T1"
        cm._primary_session_id = "S1"
        cm._allowed_page_targets = {"T1", "T2"}
        cm._allowed_target_sessions = {"T1": "S1", "T2": "S2"}
        with patch.object(cm, "close_window") as mock_close:
            cm._on_cdp_event("Target.targetDestroyed", {"targetId": "T1"})
        self.assertEqual(cm._primary_target_id, "T2")
        self.assertEqual(cm._primary_session_id, "S2")
        mock_close.assert_not_called()

    def test_flow_probe_hoster_login_action_disabled_size_and_non_xfs_countdown(self) -> None:
        """Login forms with hoster domain in action, disabled size CTAs, and non-XFS short waits behave cleanly."""
        # 1) Login form whose action has 'katfile'/'download' must NOT falsely gate a public download page
        html_login = (
            '<header><form action="https://katfile.com/login?next=/download/abc">'
            '  <input type="text" name="login"><input type="password" name="password">'
            '</form></header>'
            '<main><form method="POST"><input type="hidden" name="op" value="download2">'
            '  <button id="downloadbtn" type="submit">Create Download Link →</button>'
            '</form></main>'
        )
        res_login, _ = _eval_flow_probe("https://katfile.com/abc", html_login)
        self.assertNotEqual(res_login["state"], "human_gate")
        self.assertIn(res_login["state"], ("clicked", "cdp_click"))

        # 2) Disabled button with file size "Download (512 MB)" must NOT be misparsed as 512s countdown
        html_size = (
            '<main><button id="downloadbtn" class="download-btn" disabled="disabled">Download (512 MB)</button></main>'
        )
        res_size, _ = _eval_flow_probe("https://host.example/size", html_size)
        self.assertNotEqual(res_size["state"], "countdown")

        # 3) Non-XFS short wait with visible #countdown must NOT trigger IP cooldown
        html_short = (
            '<main><p>You must wait 30 seconds before downloading.</p>'
            '<span id="countdown">30</span></main>'
        )
        res_short, _ = _eval_flow_probe("https://otherhost.example/file", html_short)
        self.assertEqual(res_short["state"], "countdown")
        self.assertEqual(res_short["seconds"], 30)


if __name__ == "__main__":
    unittest.main()
