# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Packaging, installer script, shebang-rewriter, SPDX/NOTICE legal doc, and dependency manifest tests."""

from __future__ import annotations

import ast
import importlib.util
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest

import aether_dl.capture as capture_pkg
import aether_dl.engine as engine_pkg
import aether_dl.resolvers as resolvers_pkg
import aether_dl.torrents as torrents_pkg
from aether_dl import APP_LICENSE, COPYRIGHT
from aether_dl.updater import MANAGED_PACKAGE_NAMES
from tests.helpers import managed_bridge

ROOT = Path(__file__).resolve().parent.parent


class PackagingAndScriptsTests(unittest.TestCase):
    def test_rewrite_shebangs_handles_standard_spaces_long_paths_and_binaries(self) -> None:
        """Execute the real `REWRITE_SHEBANGS` routine from `scripts/build-release.sh` across
        standard shebangs, paths with spaces >127 bytes (pip/distlib two-line wrappers), and ELF binaries."""
        build_sh = (ROOT / "scripts" / "build-release.sh").read_text(encoding="utf-8")
        m = re.search(r"<<'REWRITE_SHEBANGS'\n(.*?)\nREWRITE_SHEBANGS", build_sh, re.DOTALL)
        self.assertIsNotNone(m, "Could not locate REWRITE_SHEBANGS heredoc in scripts/build-release.sh")
        snippet = m.group(1)  # type: ignore[union-attr]

        with tempfile.TemporaryDirectory() as tmp:
            base_dir = Path(tmp) / "User With Spaces" / ("nested_dir_" + "x" * 90)
            old_root = base_dir / "app.new.12345"
            new_root = base_dir / "app"
            bin_dir = new_root / ".venv" / "bin"
            bin_dir.mkdir(parents=True)

            std_script = bin_dir / "httpx"
            std_script.write_bytes(f"#!{old_root}/.venv/bin/python\nimport sys\nprint('ok')\n".encode("utf-8"))

            wrap_script = bin_dir / "yt-dlp"
            wrap_script.write_bytes(
                (
                    "#!/bin/sh\n"
                    f"'''exec' '{old_root}/.venv/bin/python' \"$0\" \"$@\"\n"
                    "' '''\n"
                    "import sys\n"
                ).encode("utf-8")
            )

            bin_blob = b"\x7fELF\x02\x01\x01" + str(old_root).encode("utf-8") + b"\x00\x01"
            bin_file = bin_dir / "deno"
            bin_file.write_bytes(bin_blob)

            proc = subprocess.run(
                [sys.executable, "-c", snippet, str(old_root), str(new_root)],
                stdin=subprocess.DEVNULL,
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
            self.assertEqual(bin_file.read_bytes(), bin_blob, "Binary executable must remain untouched")

    def test_shell_scripts_syntax_and_self_extracting_installer_invariants(self) -> None:
        """All shell scripts pass `bash -n`, invoke `install.sh` via `bash` (`noexec` `/tmp` safe),
        stage `NOTICE`, and exit cleanly before `__ARCHIVE_BELOW__`."""
        if sys.platform != "win32":
            for rel in ("run.sh", "install-desktop.sh", "scripts/build-release.sh"):
                res = subprocess.run(
                    ["bash", "-n", str(ROOT / rel)],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, f"{rel}: {res.stderr}")

        build_sh = (ROOT / "scripts" / "build-release.sh").read_text(encoding="utf-8")
        idx_marker = build_sh.rfind("__ARCHIVE_BELOW__")
        self.assertGreater(idx_marker, 0)
        self.assertIn("exit 0", build_sh[max(0, idx_marker - 300) : idx_marker])
        self.assertIn('bash "$PKG_SUBDIR/install.sh" "$@"', build_sh)
        self.assertIn('cp "$ROOT_DIR/NOTICE" "$STAGE_DIR/"', build_sh)
        self.assertIn('cp "$SRC_DIR/NOTICE" "$APP_NEW/"', build_sh)

    def test_gpl3_license_notice_and_legal_doc_bridge_rpc(self) -> None:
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

        with managed_bridge() as (_tmp, _db, _settings, _mgr, _win, bridge):
            lic_res = bridge._execute_action("get_legal_doc", {"name": "LICENSE"})
            self.assertEqual(lic_res["name"], "LICENSE")
            self.assertIn("GNU GENERAL PUBLIC LICENSE", lic_res["content"])

            not_res = bridge._execute_action("get_legal_doc", {"name": "NOTICE"})
            self.assertEqual(not_res["name"], "NOTICE")
            self.assertIn("Section 7(b)", not_res["content"])

            for bad in ("../README.md", "README.md", "", "aether.db"):
                with self.assertRaises(ValueError):
                    bridge._execute_action("get_legal_doc", {"name": bad})

    def test_requirements_parity_pyinstaller_ast_and_ci_jsc_syntax_runner(self) -> None:
        """Verify requirements manifests, updater package coverage, PyInstaller spec/entry AST validity,
        subpackage `__init__.py` structure, and CI's JavaScriptCore syntax-check script."""
        req_linux_lines = [
            ln.strip()
            for ln in (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        req_win_lines = [
            ln.strip()
            for ln in (ROOT / "requirements-windows.txt").read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertTrue(set(req_linux_lines).issubset(set(req_win_lines)))
        self.assertTrue(any(ln.startswith("pywebview") for ln in req_win_lines))

        req_pkgs = [re.split(r"[<>=!~;\[\s]", ln, maxsplit=1)[0] for ln in req_linux_lines]
        self.assertIn("socksio", req_pkgs)
        for req_pkg in req_pkgs:
            self.assertIn(req_pkg, MANAGED_PACKAGE_NAMES, f"{req_pkg} missing in MANAGED_PACKAGES")

        ast.parse((ROOT / "aether_dl.spec").read_text(encoding="utf-8"), filename="aether_dl.spec")
        ast.parse(
            (ROOT / "scripts" / "pyinstaller_entry.py").read_text(encoding="utf-8"),
            filename="scripts/pyinstaller_entry.py",
        )
        for pkg in (capture_pkg, torrents_pkg, resolvers_pkg, engine_pkg):
            self.assertEqual(Path(pkg.__file__).name, "__init__.py")

        ci_yml = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        m = re.search(r"Verify frontend JS syntax.*?python -c '\n(.*?)\n\s*'", ci_yml, re.DOTALL)
        self.assertIsNotNone(m, "Could not locate JSC syntax-check step in .github/workflows/ci.yml")
        if importlib.util.find_spec("gi") is not None:
            proc = subprocess.run(
                [sys.executable, "-c", textwrap.dedent(m.group(1))],  # type: ignore[union-attr]
                cwd=str(ROOT),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("aether_dl/ui/i18n.js", proc.stdout)
            self.assertIn("aether_dl/ui/app.js", proc.stdout)


if __name__ == "__main__":
    unittest.main()
