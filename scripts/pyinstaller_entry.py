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


def _get_win32_std_handle_val(k32: Any, std_id: int) -> int:
    """Return the raw numeric Win32 std HANDLE (0 if unavailable or INVALID_HANDLE_VALUE)."""
    get_std = getattr(k32, "GetStdHandle", None)
    if not callable(get_std):
        return 0
    try:
        _bind_win32(get_std, [ctypes.c_uint32], ctypes.c_void_p)
        h = _ptr_val(get_std(std_id))
        invalid_handle = (1 << (ctypes.sizeof(ctypes.c_void_p) * 8)) - 1
        return 0 if (not h or h == invalid_handle) else h
    except Exception:  # noqa: BLE001
        return 0


def _try_wrap_win32_std_handle(k32: Any, std_id: int) -> Any:
    """Wrap an already-redirected Win32 pipe/file HANDLE (e.g. headless CI `--version | Out-String`)."""
    get_ftype = getattr(k32, "GetFileType", None)
    if not callable(get_ftype):
        return None
    try:
        import msvcrt  # type: ignore[import-not-found]
    except Exception:  # noqa: BLE001
        return None
    try:
        _bind_win32(get_ftype, [ctypes.c_void_p], ctypes.c_uint32)
        h = _get_win32_std_handle_val(k32, std_id)
        if not h:
            return None
        if int(get_ftype(ctypes.c_void_p(h)) or 0) == 0:
            return None
        fd = msvcrt.open_osfhandle(h, os.O_WRONLY | getattr(os, "O_TEXT", 0))
        return os.fdopen(fd, "w", encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        return None


def _has_cli_info_flag(argv: list[str]) -> bool:
    """Return True if a CLI info flag appears before the `--` end-of-options delimiter."""
    cli_info_flags = ("--version", "-V", "--help", "-h")
    for arg in argv:
        if arg == "--":
            break
        if arg in cli_info_flags:
            return True
    return False


def _ensure_valid_stdio() -> None:
    """Attach parent console or redirected pipe for CLI flags under `console=False` and guard `None` streams."""
    if (
        sys.platform == "win32"
        and sys.stdout is None
        and _has_cli_info_flag(sys.argv[1:])
    ):
        windll = getattr(ctypes, "windll", None)
        if windll is not None and hasattr(windll, "kernel32"):
            k32 = windll.kernel32
            h_out = _get_win32_std_handle_val(k32, _STD_OUTPUT_HANDLE)
            h_err = _get_win32_std_handle_val(k32, _STD_ERROR_HANDLE)
            wrapped_out = _try_wrap_win32_std_handle(k32, _STD_OUTPUT_HANDLE)
            if wrapped_out is not None:
                sys.stdout = wrapped_out
                if sys.stderr is None:
                    # When stderr is redirected to stdout (`2>&1`), both share the same Win32 HANDLE;
                    # reuse `wrapped_out` so we never double-wrap and double-close the same OS handle.
                    if h_err and h_err == h_out:
                        sys.stderr = wrapped_out
                    else:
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
