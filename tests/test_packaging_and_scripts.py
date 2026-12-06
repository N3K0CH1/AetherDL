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
        for rel in ("run.sh", "install-desktop.sh", "scripts/build-release.sh"):
            p = ROOT / rel
            res = subprocess.run(["bash", "-n", str(p)], capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, f"{rel}: {res.stderr}")

        build_sh = (ROOT / "scripts" / "build-release.sh").read_text(encoding="utf-8")
        idx_marker = build_sh.rfind("__ARCHIVE_BELOW__")
        self.assertGreater(idx_marker, 0)
        preceding = build_sh[max(0, idx_marker - 300) : idx_marker]
        self.assertIn("exit 0", preceding)


if __name__ == "__main__":
    unittest.main()
