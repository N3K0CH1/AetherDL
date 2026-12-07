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
from typing import Any

from .app_window import AetherApplication


def _release_app_resources(app: Any) -> None:
    """Idempotently stop engines, capture browsers, proxy relays and the DB before exit / re-exec."""
    fn = getattr(app, "shutdown_all_resources", None)
    if callable(fn):
        try:
            fn()
        except Exception:
            pass
    try:
        # os.execv skips atexit handlers: close any process-global SOCKS relay listeners explicitly
        from .proxy_manager import _shutdown_global_relays

        _shutdown_global_relays()
    except Exception:
        pass


def _mark_fds_cloexec(min_fd: int = 3) -> int:
    """Set FD_CLOEXEC on every descriptor >= min_fd so os.execv never leaks sockets/pipes into the new image.

    Python's own descriptors are non-inheritable (PEP 446), but C libraries (GLib, WebKit, libnotify,
    torrent RPC clients) may open descriptors without O_CLOEXEC. Returns the count that was changed.
    """
    try:
        fds = [int(n) for n in os.listdir("/proc/self/fd") if n.isdigit()]
    except OSError:
        return 0
    changed = 0
    for fd in fds:
        if fd < min_fd:
            continue
        try:
            if os.get_inheritable(fd):
                os.set_inheritable(fd, False)
                changed += 1
        except OSError:
            continue
    return changed


def main(argv: list[str] | None = None) -> int:
    app = AetherApplication()
    code = app.run(argv if argv is not None else sys.argv)
    _release_app_resources(app)
    if getattr(app, "_restart_requested", False):
        pkg_root = str(Path(__file__).resolve().parent.parent)
        cur_pypath = os.environ.get("PYTHONPATH", "")
        parts = [p for p in cur_pypath.split(os.pathsep) if p]
        if pkg_root not in parts:
            os.environ["PYTHONPATH"] = os.pathsep.join([pkg_root, *parts])
        for stream in (sys.stdout, sys.stderr):
            try:
                stream.flush()
            except Exception:
                pass
        _mark_fds_cloexec()
        os.execv(sys.executable, [sys.executable, "-m", "aether_dl.main"])
    return code


if __name__ == "__main__":
    raise SystemExit(main())
