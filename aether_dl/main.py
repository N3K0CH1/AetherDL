# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Entrypoint for AetherDL desktop application (Linux GTK4/WebKitGTK & Windows Edge WebView2)."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

# Proprietary NVIDIA drivers (common on GNOME/Ubuntu) can render WebKitGTK blank
# with the DMABUF renderer; fall back to the safe path unless the user opted in.
if (
    sys.platform != "win32"
    and os.path.exists("/proc/driver/nvidia")
    and "WEBKIT_DISABLE_DMABUF_RENDERER" not in os.environ
):
    os.environ["WEBKIT_DISABLE_DMABUF_RENDERER"] = "1"

from . import APP_NAME, APP_VERSION

if sys.platform != "win32":
    try:
        from .app_window import AetherApplication
    except Exception:  # pragma: no cover
        AetherApplication = None  # type: ignore[assignment,misc]
else:
    AetherApplication = None  # type: ignore[assignment,misc]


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
    if sys.platform == "win32":
        return 0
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
    eff_argv = list(argv if argv is not None else sys.argv)
    opt_args: list[str] = []
    for raw_a in eff_argv[1:]:
        if raw_a == "--":
            break
        opt_args.append(raw_a)
    if any(arg in ("--version", "-V") for arg in opt_args):
        print(f"{APP_NAME} {APP_VERSION}")
        return 0
    if any(arg in ("--help", "-h") for arg in opt_args):
        print(
            f"{APP_NAME} {APP_VERSION}\n"
            "Usage: aether-dl [--version] [--help] [URL | MAGNET | FILE.torrent ...]"
        )
        return 0

    if sys.platform == "win32":
        from .win_window import run_windows_app

        return run_windows_app(eff_argv)

    if AetherApplication is None:
        raise RuntimeError("GTK4 / WebKitGTK 6.0 (PyGObject) is required to run AetherDL on Linux.")

    app = AetherApplication()
    code = app.run(eff_argv)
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
