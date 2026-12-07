# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Packaging & shell script tests executing the real installer REWRITE_SHEBANGS routine."""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class PackagingAndScriptsTests(unittest.TestCase):
    def test_rewrite_shebangs_handles_standard_spaces_long_paths_and_binaries(self) -> None:
        """Extract the EXACT REWRITE_SHEBANGS Python snippet from scripts/build-release.sh and execute it
        against standard shebangs, paths with spaces, paths >127 bytes (pip/distlib two-line wrappers),
        and binary files."""
        build_sh = (ROOT / "scripts" / "build-release.sh").read_text(encoding="utf-8")
        m = re.search(r"<<'REWRITE_SHEBANGS'\n(.*?)\nREWRITE_SHEBANGS", build_sh, re.DOTALL)
        self.assertIsNotNone(m, "Could not locate REWRITE_SHEBANGS heredoc in scripts/build-release.sh")
        snippet = m.group(1)

        with tempfile.TemporaryDirectory() as tmp:
            # Test 1: path with spaces AND > 127 bytes
            base_dir = Path(tmp) / "User With Spaces" / ("nested_dir_" + "x" * 90)
            old_root = base_dir / "app.new.12345"
            new_root = base_dir / "app"
            bin_dir = new_root / ".venv" / "bin"
            bin_dir.mkdir(parents=True)

            # Standard single-line shebang script
            std_script = bin_dir / "httpx"
            std_script.write_bytes(
                f"#!{old_root}/.venv/bin/python\nimport sys\nprint('ok')\n".encode("utf-8")
            )

            # Two-line pip/distlib wrapper used when path has spaces or exceeds 127 bytes
            wrap_script = bin_dir / "yt-dlp"
            wrap_script.write_bytes(
                (
                    "#!/bin/sh\n"
                    f"'''exec' '{old_root}/.venv/bin/python' \"$0\" \"$@\"\n"
                    "' '''\n"
                    "import sys\n"
                ).encode("utf-8")
            )

            # Binary file accidentally containing old_root bytes (must NOT be modified!)
            bin_blob = b"\x7fELF\x02\x01\x01" + str(old_root).encode("utf-8") + b"\x00\x01"
            bin_file = bin_dir / "deno"
            bin_file.write_bytes(bin_blob)

            proc = subprocess.run(
                [sys.executable, "-c", snippet, str(old_root), str(new_root)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)

            std_out = std_script.read_text(encoding="utf-8")
            self.assertTrue(std_out.startswith(f"#!{new_root}/.venv/bin/python\n"))
            self.assertNotIn("app.new.12345", std_out)

            wrap_out = wrap_script.read_text(encoding="utf-8")
            self.assertIn(f"'''exec' '{new_root}/.venv/bin/python'", wrap_out)
            self.assertNotIn("app.new.12345", wrap_out)

            self.assertEqual(bin_file.read_bytes(), bin_blob, "Binary executable must remain untouched!")

    def test_shell_scripts_syntax_and_installer_exit_before_archive(self) -> None:
        """All shell scripts pass bash -n and build-release.sh has 'exit 0' before __ARCHIVE_BELOW__."""
        if sys.platform != "win32":
            for rel in ("run.sh", "install-desktop.sh", "scripts/build-release.sh"):
                p = ROOT / rel
                res = subprocess.run(["bash", "-n", str(p)], capture_output=True, text=True, check=False)
                self.assertEqual(res.returncode, 0, f"{rel}: {res.stderr}")

        build_sh = (ROOT / "scripts" / "build-release.sh").read_text(encoding="utf-8")
        idx_marker = build_sh.rfind("__ARCHIVE_BELOW__")
        self.assertGreater(idx_marker, 0)
        preceding = build_sh[max(0, idx_marker - 300) : idx_marker]
        self.assertIn("exit 0", preceding)
        self.assertIn('cp "$ROOT_DIR/NOTICE" "$STAGE_DIR/"', build_sh)
        self.assertIn('cp "$SRC_DIR/NOTICE" "$APP_NEW/"', build_sh)

    def test_gpl3_license_notice_headers_and_legal_doc_bridge(self) -> None:
        from aether_dl import APP_LICENSE, COPYRIGHT
        from aether_dl.bridge import Bridge
        from tests.helpers import managed_download_manager

        class _StubWin:
            def eval_js(self, _code: str) -> None:
                pass

            def send_notification(self, *_args: object, **_kwargs: object) -> None:
                pass

        self.assertEqual(APP_LICENSE, "GPL-3.0-or-later")
        self.assertEqual(COPYRIGHT, "Copyright (C) 2026 N3K0CH1")

        lic_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
        self.assertIn("GNU GENERAL PUBLIC LICENSE", lic_text)
        self.assertIn("Version 3, 29 June 2007", lic_text)

        notice_text = (ROOT / "NOTICE").read_text(encoding="utf-8")
        for needle in (
            "Copyright (C) 2026 N3K0CH1",
            "Section 5(d)",
            "Section 7(b)",
            "Section 7(c)",
            "flychscake",
            "MIT License",
        ):
            self.assertIn(needle, notice_text)

        for py_file in sorted((ROOT / "aether_dl").rglob("*.py")):
            head = py_file.read_text(encoding="utf-8")[:400]
            self.assertIn("SPDX-License-Identifier: GPL-3.0-or-later", head, str(py_file.relative_to(ROOT)))
            self.assertIn("NOTICE", head, str(py_file.relative_to(ROOT)))

        from tests.ui_bundle import read_ui_app_js
        app_js = read_ui_app_js()
        self.assertIn("ABSOLUTELY NO WARRANTY", app_js)
        self.assertIn("View License (GPL-3.0)", app_js)
        self.assertIn("View Notice &amp; Terms", app_js)

        with managed_download_manager() as (_tmp, db, settings, mgr):
            bridge = Bridge(_StubWin(), db, mgr, settings)
            lic_res = bridge._execute_action("get_legal_doc", {"name": "LICENSE"})
            self.assertEqual(lic_res["name"], "LICENSE")
            self.assertIn("GNU GENERAL PUBLIC LICENSE", lic_res["content"])

            not_res = bridge._execute_action("get_legal_doc", {"name": "NOTICE"})
            self.assertEqual(not_res["name"], "NOTICE")
            self.assertIn("Section 7(b)", not_res["content"])

            for bad in ("../README.md", "README.md", "", "aether.db"):
                with self.assertRaises(ValueError):
                    bridge._execute_action("get_legal_doc", {"name": bad})

    def test_ci_workflow_jsc_checks_i18n_and_app_js_and_updater_manages_all_requirements(self) -> None:
        """Verify .github/workflows/ci.yml syntax-checks both i18n.js and app.js in JSC 6.0,
        and every package in requirements.txt (including socksio) is registered in updater.MANAGED_PACKAGES."""
        from aether_dl.updater import MANAGED_PACKAGE_NAMES

        ci_yml = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("aether_dl/ui/i18n.js", ci_yml)
        self.assertIn("aether_dl/ui/app.js", ci_yml)
        self.assertIn("check_syntax", ci_yml)

        # Extract the exact inline JSC syntax-check snippet from ci.yml and run it when gi is available!
        m = re.search(r"Verify frontend JS syntax.*?python -c '\n(.*?)\n\s*'", ci_yml, re.DOTALL)
        self.assertIsNotNone(m, "Could not locate JSC syntax-check step in .github/workflows/ci.yml")
        import importlib.util
        import textwrap

        if importlib.util.find_spec("gi") is not None:
            proc = subprocess.run(
                [sys.executable, "-c", textwrap.dedent(m.group(1))],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("aether_dl/ui/i18n.js", proc.stdout)
            self.assertIn("aether_dl/ui/app.js", proc.stdout)

        req_lines = [
            re.split(r"[<>=!~;\[\s]", ln.strip(), maxsplit=1)[0]
            for ln in (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertIn("socksio", req_lines)
        for req_pkg in req_lines:
            self.assertIn(req_pkg, MANAGED_PACKAGE_NAMES, f"{req_pkg} from requirements.txt missing in MANAGED_PACKAGES")


if __name__ == "__main__":
    unittest.main()
