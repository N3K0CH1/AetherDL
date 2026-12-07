# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""PyInstaller entrypoint for standalone Windows AetherDL builds."""

from __future__ import annotations

import ctypes
import os
import sys
from typing import Any

_STD_OUTPUT_HANDLE = 0xFFFFFFF5  # (DWORD)-11
_STD_ERROR_HANDLE = 0xFFFFFFF4   # (DWORD)-12
_ATTACH_PARENT_PROCESS = 0xFFFFFFFF


def _bind_win32(fn: Any, argtypes: list[Any], restype: Any) -> Any:
    """Assign explicit 64-bit-safe `.argtypes` and `.restype` onto a Win32 ctypes callable (mock-safe)."""
    try:
        fn.argtypes = argtypes
        fn.restype = restype
    except (AttributeError, TypeError):
        pass
    return fn


def _ptr_val(val: Any) -> int:
    if val is None:
        return 0
    if isinstance(val, ctypes.c_void_p):
        return int(val.value or 0) & 0xFFFFFFFFFFFFFFFF
    return int(val) & 0xFFFFFFFFFFFFFFFF


def _try_wrap_win32_std_handle(k32: Any, std_id: int) -> Any:
    """Wrap an already-redirected Win32 pipe/file HANDLE (e.g. headless CI `--version | Out-String`)."""
    get_std = getattr(k32, "GetStdHandle", None)
    get_ftype = getattr(k32, "GetFileType", None)
    if not callable(get_std) or not callable(get_ftype):
        return None
    try:
        import msvcrt  # type: ignore[import-not-found]
    except Exception:  # noqa: BLE001
        return None
    try:
        _bind_win32(get_std, [ctypes.c_uint32], ctypes.c_void_p)
        _bind_win32(get_ftype, [ctypes.c_void_p], ctypes.c_uint32)
        h = _ptr_val(get_std(std_id))
        invalid_handle = (1 << (ctypes.sizeof(ctypes.c_void_p) * 8)) - 1
        if not h or h == invalid_handle:
            return None
        if int(get_ftype(ctypes.c_void_p(h)) or 0) == 0:
            return None
        fd = msvcrt.open_osfhandle(h, os.O_WRONLY | getattr(os, "O_TEXT", 0))
        return os.fdopen(fd, "w", encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        return None


def _ensure_valid_stdio() -> None:
    """Attach parent console or redirected pipe for CLI flags under `console=False` and guard `None` streams."""
    cli_info_flags = ("--version", "-V", "--help", "-h")
    if (
        sys.platform == "win32"
        and sys.stdout is None
        and any(arg in cli_info_flags for arg in sys.argv[1:])
    ):
        windll = getattr(ctypes, "windll", None)
        if windll is not None and hasattr(windll, "kernel32"):
            k32 = windll.kernel32
            wrapped_out = _try_wrap_win32_std_handle(k32, _STD_OUTPUT_HANDLE)
            if wrapped_out is not None:
                sys.stdout = wrapped_out
                if sys.stderr is None:
                    sys.stderr = _try_wrap_win32_std_handle(k32, _STD_ERROR_HANDLE) or wrapped_out
            else:
                try:
                    attach_fn = _bind_win32(k32.AttachConsole, [ctypes.c_uint32], ctypes.c_int)
                    if attach_fn(_ATTACH_PARENT_PROCESS):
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
