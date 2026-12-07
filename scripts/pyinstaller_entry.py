# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""PyInstaller entrypoint for standalone Windows AetherDL builds."""

from __future__ import annotations

import ctypes
import os
import sys


def _ensure_valid_stdio() -> None:
    """Attach parent console for CLI flags under `console=False` and guard `None` stdio streams."""
    cli_info_flags = ("--version", "-V", "--help", "-h")
    if (
        sys.platform == "win32"
        and sys.stdout is None
        and any(arg in cli_info_flags for arg in sys.argv[1:])
    ):
        windll = getattr(ctypes, "windll", None)
        if windll is not None and hasattr(windll, "kernel32"):
            try:
                # ATTACH_PARENT_PROCESS = -1 (0xFFFFFFFF)
                if windll.kernel32.AttachConsole(ctypes.c_uint32(0xFFFFFFFF)):
                    sys.stdout = open("CONOUT$", "w", encoding="utf-8", errors="replace")  # noqa: SIM115
                    if sys.stderr is None:
                        sys.stderr = open("CONOUT$", "w", encoding="utf-8", errors="replace")  # noqa: SIM115
            except Exception:  # noqa: BLE001
                pass

    if sys.stdin is None:
        sys.stdin = open(os.devnull, "r", encoding="utf-8")  # noqa: SIM115
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115


if __name__ == "__main__":
    import multiprocessing

    multiprocessing.freeze_support()
    _ensure_valid_stdio()
    from aether_dl.main import main

    raise SystemExit(main(sys.argv))
