# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Entrypoint for AetherDL desktop application."""

from __future__ import annotations

import os
import sys

# Proprietary NVIDIA drivers (common on GNOME/Ubuntu) can render WebKitGTK blank
# with the DMABUF renderer; fall back to the safe path unless the user opted in.
if os.path.exists("/proc/driver/nvidia") and "WEBKIT_DISABLE_DMABUF_RENDERER" not in os.environ:
    os.environ["WEBKIT_DISABLE_DMABUF_RENDERER"] = "1"

from pathlib import Path

from .app_window import AetherApplication


def main(argv: list[str] | None = None) -> int:
    app = AetherApplication()
    code = app.run(argv if argv is not None else sys.argv)
    if getattr(app, "_restart_requested", False):
        pkg_root = str(Path(__file__).resolve().parent.parent)
        cur_pypath = os.environ.get("PYTHONPATH", "")
        parts = [p for p in cur_pypath.split(os.pathsep) if p]
        if pkg_root not in parts:
            os.environ["PYTHONPATH"] = os.pathsep.join([pkg_root, *parts])
        os.execv(sys.executable, [sys.executable, "-m", "aether_dl.main"])
    return code


if __name__ == "__main__":
    raise SystemExit(main())
