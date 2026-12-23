# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Cross-platform (Linux + Windows) helpers: user dirs, external tool discovery, file reveal & process trees."""

from __future__ import annotations

import ctypes
import ntpath
import os
import shlex
import subprocess
import sys
import threading
import time
import uuid
import webbrowser
from pathlib import Path
from typing import Any

from .fs_io import _WinOverlapped, _bind_win32, _host_path, _kill_process_tree, _safe_which, _win_long_fs_path

IS_WINDOWS: bool = sys.platform == "win32"
_INIT_IS_WINDOWS: bool = IS_WINDOWS

CREATE_NO_WINDOW: int = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
CREATE_NEW_PROCESS_GROUP: int = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)

# Windows Known Folder GUID for Downloads: {374DE290-123F-4565-9164-39C4925E467B}
FOLDERID_DOWNLOADS = "{374DE290-123F-4565-9164-39C4925E467B}"

_JS_RUNTIMES_LOCK = threading.Lock()
_JS_RUNTIMES_CACHE: tuple[float, tuple[bool, str, str], dict[str, dict[str, str]]] | None = None
_BSDTAR_LOCK = threading.Lock()
_BSDTAR_PROBE_CACHE: dict[str, bool] = {}


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_uint32),
        ("Data2", ctypes.c_uint16),
        ("Data3", ctypes.c_uint16),
        ("Data4", ctypes.c_ubyte * 8),
    ]


def _on_windows() -> bool:
    """Detect Windows runtime (respecting unit tests patching either `sys.platform` or `IS_WINDOWS`)."""
    if IS_WINDOWS != _INIT_IS_WINDOWS:
        return bool(IS_WINDOWS)
    return sys.platform == "win32"


def popen_hidden_kwargs() -> dict[str, Any]:
    """Return `subprocess.Popen`/`run` kwargs that suppress console windows & isolate process groups."""
    if _on_windows():
        return {"creationflags": CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP}
    return {"start_new_session": True}


def terminate_process_tree(proc: subprocess.Popen[Any] | None, timeout: float = 2.0) -> None:
    """Terminate `proc` and all of its descendants cleanly on Windows (`taskkill /T`) and POSIX (`killpg`)."""
    wait_s = max(0.2, float(timeout))
    _kill_process_tree(proc, term_timeout=wait_s, kill_timeout=max(0.5, wait_s), force_windows=_on_windows())


def data_home() -> Path:
    """Return user app-data base dir (`%LOCALAPPDATA%` on Windows, `XDG_DATA_HOME` on Linux).

    Callers append `"aether-dl"`, resolving to `%LOCALAPPDATA%\\aether-dl` on Windows
    and `~/.local/share/aether-dl` on Linux.
    """
    if _on_windows():
        raw_local = (os.environ.get("LOCALAPPDATA") or "").strip()
        if raw_local:
            p = _host_path(os.path.expandvars(raw_local)).expanduser()
            if p.is_absolute() or (len(str(p)) >= 2 and str(p)[1] == ":") or str(p).startswith("\\\\"):
                return p
        userprofile = (os.environ.get("USERPROFILE") or "").strip()
        if userprofile:
            return _host_path(userprofile) / "AppData" / "Local"
        return _host_path(os.path.expanduser("~")) / "AppData" / "Local"

    raw = (os.environ.get("XDG_DATA_HOME") or "").strip()
    if raw:
        p = _host_path(os.path.expandvars(raw)).expanduser()
        if p.is_absolute():
            return p
    return _host_path(os.path.expanduser("~")) / ".local" / "share"


def xdg_download_dir() -> Path:
    """The user's real Downloads folder (`FOLDERID_Downloads` on Windows, `user-dirs.dirs` on Linux)."""
    if _on_windows():
        windll = getattr(ctypes, "windll", None)
        if windll is not None and hasattr(windll, "shell32"):
            folder_guid = _GUID.from_buffer_copy(uuid.UUID(FOLDERID_DOWNLOADS).bytes_le)
            path_ptr = ctypes.c_wchar_p()
            try:
                shget = _bind_win32(
                    windll.shell32.SHGetKnownFolderPath,
                    [
                        ctypes.POINTER(_GUID),
                        ctypes.c_uint32,
                        ctypes.c_void_p,
                        ctypes.POINTER(ctypes.c_wchar_p),
                    ],
                    ctypes.c_int32,
                )
                hr = shget(
                    ctypes.byref(folder_guid),
                    0,
                    None,
                    ctypes.byref(path_ptr),
                )
                if int(hr) == 0 and path_ptr.value:
                    return Path(path_ptr.value)
            except Exception:  # noqa: BLE001
                pass
            finally:
                try:
                    raw_addr = ctypes.cast(path_ptr, ctypes.c_void_p).value
                    if (raw_addr or path_ptr.value) and hasattr(windll, "ole32"):
                        cotask_free = _bind_win32(
                            windll.ole32.CoTaskMemFree,
                            [ctypes.c_void_p],
                            None,
                        )
                        cotask_free(path_ptr)
                except Exception:  # noqa: BLE001
                    pass
        userprofile = (os.environ.get("USERPROFILE") or "").strip()
        if userprofile:
            return Path(userprofile) / "Downloads"
        return Path.home() / "Downloads"

    env = (os.environ.get("XDG_DOWNLOAD_DIR") or "").strip()
    if env:
        cand = Path(os.path.expandvars(env)).expanduser()
        if cand.is_absolute():
            return cand
    cfg_raw = (os.environ.get("XDG_CONFIG_HOME") or "").strip()
    cfg_base = Path(os.path.expandvars(cfg_raw)).expanduser() if cfg_raw else (Path.home() / ".config")
    if not cfg_base.is_absolute():
        cfg_base = Path.home() / ".config"
    cfg = cfg_base / "user-dirs.dirs"
    try:
        for line in cfg.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if line.startswith("XDG_DOWNLOAD_DIR="):
                raw = shlex.split(line.split("=", 1)[1])[0]
                path = raw.replace("${HOME}", str(Path.home())).replace("$HOME", str(Path.home()))
                cand = Path(os.path.expandvars(path)).expanduser()
                if path and cand.is_absolute() and cand != Path.home():
                    return cand
    except (OSError, ValueError, IndexError):
        pass
    return Path.home() / "Downloads"


def search_prefixes() -> list[str]:
    """Return deduplicated existing filesystem prefixes for distro, Homebrew, Nix, Guix & user installs."""
    if _on_windows():
        win_candidates = [
            getattr(sys, "_MEIPASS", "") or "",
            sys.prefix,
            sys.base_prefix,
            str(data_home() / "aether-dl"),
        ]
        prefixes_w: list[str] = []
        seen_w: set[str] = set()
        for p in win_candidates:
            if not p:
                continue
            norm = os.path.normpath(p)
            if norm not in seen_w and os.path.isdir(norm):
                seen_w.add(norm)
                prefixes_w.append(norm)
        return prefixes_w

    home = str(Path.home())
    raw_candidates: list[str] = []
    hb_env = os.environ.get("HOMEBREW_PREFIX", "").strip()
    if hb_env:
        raw_candidates.append(hb_env)
    raw_candidates.extend(
        [
            "/home/linuxbrew/.linuxbrew",
            f"{home}/.linuxbrew",
            "/opt/homebrew",
            sys.prefix,
            sys.base_prefix,
            "/usr",
            "/usr/local",
            f"{home}/.local",
        ]
    )
    nix_profiles = os.environ.get("NIX_PROFILES", "").strip()
    if nix_profiles:
        raw_candidates.extend(nix_profiles.split())
    raw_candidates.extend(
        [
            "/run/current-system/sw",
            f"{home}/.nix-profile",
            "/nix/var/nix/profiles/default",
            f"{home}/.guix-profile",
            "/run/current-system/profile",
        ]
    )

    prefixes: list[str] = []
    seen: set[str] = set()
    for p in raw_candidates:
        if not p:
            continue
        norm = os.path.normpath(p)
        if os.path.isabs(norm) and norm not in seen and os.path.isdir(norm):
            seen.add(norm)
            prefixes.append(norm)
    return prefixes


_WIN_REG_CACHE_LOCK = threading.Lock()
_WIN_REG_TOOLS_CACHE: tuple[float, tuple[Any, ...], tuple[Any, ...], list[Path]] | None = None


def _windows_registry_tool_dirs() -> list[Path]:
    """Discover 7-Zip and WinRAR install directories registered in the Windows Registry."""
    global _WIN_REG_TOOLS_CACHE
    if not _on_windows():
        return []
    try:
        import winreg  # type: ignore[import-not-found]
    except ImportError:
        return []

    open_key_fn = getattr(winreg, "OpenKey", None)
    query_val_fn = getattr(winreg, "QueryValueEx", None)
    # Keep live object references alongside IDs so GC can never cause an ABA `id(winreg)` cache hit
    cache_refs = (winreg, open_key_fn, query_val_fn)
    cache_key = (
        id(winreg),
        id(open_key_fn),
        id(query_val_fn),
        os.environ.get("SystemRoot", ""),
        os.environ.get("ProgramFiles", ""),
        os.environ.get("ProgramFiles(x86)", ""),
    )
    now_mono = time.monotonic()
    with _WIN_REG_CACHE_LOCK:
        if (
            _WIN_REG_TOOLS_CACHE is not None
            and _WIN_REG_TOOLS_CACHE[2] == cache_key
            and (now_mono - _WIN_REG_TOOLS_CACHE[0]) < 30.0
        ):
            return list(_WIN_REG_TOOLS_CACHE[3])

    found: list[Path] = []
    seen: set[str] = set()
    hives = [
        getattr(winreg, "HKEY_LOCAL_MACHINE", None),
        getattr(winreg, "HKEY_CURRENT_USER", None),
    ]
    view_flags = [
        getattr(winreg, "KEY_READ", 0x20019) | getattr(winreg, "KEY_WOW64_64KEY", 0x0100),
        getattr(winreg, "KEY_READ", 0x20019) | getattr(winreg, "KEY_WOW64_32KEY", 0x0200),
        getattr(winreg, "KEY_READ", 0x20019),
    ]
    probes: tuple[tuple[str, tuple[str, ...], bool], ...] = (
        (r"SOFTWARE\7-Zip", ("Path64", "Path"), False),
        (r"SOFTWARE\7-Zip-Zstandard", ("Path64", "Path"), False),
        (r"SOFTWARE\WinRAR", ("exe64", "exe32"), True),
        (r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\7zFM.exe", ("Path", ""), False),
        (r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\WinRAR.exe", ("Path", ""), False),
    )

    def _record_dir(raw_val: str, is_file_hint: bool) -> None:
        cleaned = str(raw_val or "").strip().strip('"')
        if not cleaned:
            return
        cand = _host_path(os.path.expandvars(cleaned))
        if is_file_hint or cand.suffix.lower() == ".exe":
            cand = cand.parent
        key_low = str(cand).lower().rstrip("\\/")
        if key_low and key_low not in seen:
            seen.add(key_low)
            found.append(cand)

    for hive in hives:
        if hive is None:
            continue
        for subkey, value_names, is_file_val in probes:
            for access in view_flags:
                try:
                    with winreg.OpenKey(hive, subkey, 0, access) as key:
                        for vname in value_names:
                            try:
                                val, _ = winreg.QueryValueEx(key, vname)
                                if isinstance(val, str) and val.strip():
                                    if not is_file_val and vname == "Path" and ";" in val:
                                        for part in val.split(";"):
                                            if part.strip():
                                                _record_dir(part, False)
                                    else:
                                        _record_dir(val, is_file_val or not vname)
                            except OSError:
                                continue
                except OSError:
                    continue

    with _WIN_REG_CACHE_LOCK:
        _WIN_REG_TOOLS_CACHE = (time.monotonic(), cache_refs, cache_key, list(found))
    return found


def _windows_binary_search_dirs() -> list[Path]:
    """Ordered search directories for bundled, per-user, registry, and package-manager tools on Windows."""
    dirs: list[Path] = []
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        mp = _host_path(meipass)
        dirs.extend([mp / "bin", mp])
    exe_parent = _host_path(sys.executable).parent
    dirs.extend([exe_parent / "bin", exe_parent, exe_parent / "Scripts"])
    local_data = data_home()
    dirs.append(local_data / "aether-dl" / "bin")

    pf = _host_path(os.environ.get("ProgramFiles") or r"C:\Program Files")
    pf86 = _host_path(os.environ.get("ProgramFiles(x86)") or r"C:\Program Files (x86)")
    prog_data = _host_path(os.environ.get("ProgramData") or r"C:\ProgramData")
    user_home = _host_path(os.environ.get("USERPROFILE") or os.path.expanduser("~"))

    dirs.extend(
        [
            pf / "7-Zip",
            pf86 / "7-Zip",
            local_data / "Programs" / "7-Zip",
            pf / "7-Zip-Zstandard",
            pf86 / "7-Zip-Zstandard",
            user_home / "scoop" / "apps" / "7zip" / "current",
            pf / "PeaZip" / "res" / "bin" / "7z",
            pf86 / "PeaZip" / "res" / "bin" / "7z",
            pf / "WinRAR",
            pf86 / "WinRAR",
            local_data / "Programs" / "WinRAR",
            user_home / "scoop" / "apps" / "winrar" / "current",
            pf / "qBittorrent",
            pf86 / "qBittorrent",
            pf / "Transmission",
            pf / "aria2",
            pf / "FFmpeg" / "bin",
            local_data / "Microsoft" / "WinGet" / "Links",
            user_home / "scoop" / "shims",
            prog_data / "chocolatey" / "bin",
        ]
    )
    dirs.extend(_windows_registry_tool_dirs())
    return dirs


def _is_executable_file(path: str | Path, *, windows: bool) -> bool:
    p = str(path)
    if not os.path.isfile(p):
        return False
    if windows:
        return p.lower().endswith((".exe", ".cmd", ".bat", ".com"))
    return os.access(p, os.X_OK)


def find_binary(name: str) -> str | None:
    """Locate an executable on PATH or inside platform-standard install prefixes."""
    if not name or os.sep in name or "/" in name or "\\" in name or ".." in name:
        return None
    if _on_windows():
        found = _safe_which(name)
        if found:
            return found
        has_ext = name.lower().endswith((".exe", ".cmd", ".bat", ".com"))
        if not has_ext:
            found_exe = _safe_which(f"{name}.exe")
            if found_exe:
                return found_exe
        names = [name] if has_ext else [f"{name}.exe", f"{name}.cmd", f"{name}.bat", f"{name}.com"]
        for bdir in _windows_binary_search_dirs():
            for nm in names:
                cand = bdir / nm
                if _is_executable_file(cand, windows=True):
                    return str(cand)
        return None

    found = _safe_which(name)
    if found:
        return found
    extra_bins = [
        str(_host_path(sys.executable).parent / name),
        *[f"{p}/bin/{name}" for p in search_prefixes()],
        f"/snap/bin/{name}",
        f"/var/lib/flatpak/exports/bin/{name}",
        f"/usr/local/sbin/{name}",
        f"/usr/sbin/{name}",
    ]
    for cand in extra_bins:
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def find_tool(*names: str) -> str | None:
    """First available executable among alternatives (e.g. 7z/7zz/7za/7zr)."""
    for name in names:
        path = find_binary(name)
        if path:
            return path
    return None


def find_7z() -> str | None:
    if _on_windows():
        return find_tool("7z", "7zz", "7za", "7zr", "7zip", "NanaZipC")
    return find_tool("7z", "7zz", "7za", "7zr", "7zip")


def find_unrar() -> str | None:
    if _on_windows():
        return find_tool("UnRAR", "unrar", "Rar", "rar")
    return find_tool("unrar", "unrar-free", "rar")


def _is_libarchive_tar_binary(bin_path: str) -> bool:
    """Verify whether a `tar` executable is libarchive `bsdtar` (such as Windows 10/11 `System32\\tar.exe`)."""
    norm = str(bin_path or "").strip()
    if not norm or not os.path.isfile(norm):
        return False
    with _BSDTAR_LOCK:
        cached = _BSDTAR_PROBE_CACHE.get(norm)
    if cached is not None:
        return cached
    is_bsd = False
    try:
        res = subprocess.run(
            [norm, "--version"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=3.0,
            check=False,
            **popen_hidden_kwargs(),
        )
        ver_txt = (res.stdout or b"").decode("utf-8", errors="ignore").lower()
        is_bsd = res.returncode == 0 and ("bsdtar" in ver_txt or "libarchive" in ver_txt)
    except Exception:  # noqa: BLE001
        is_bsd = False
    with _BSDTAR_LOCK:
        _BSDTAR_PROBE_CACHE[norm] = is_bsd
    return is_bsd


def find_bsdtar() -> str | None:
    """Locate `bsdtar` (including Windows 10/11 built-in `System32\\tar.exe` backed by libarchive)."""
    direct = find_binary("bsdtar")
    if direct:
        return direct
    if _on_windows():
        sys_root = (
            os.environ.get("SystemRoot")
            or os.environ.get("WINDIR")
            or r"C:\Windows"
        ).strip()
        candidates: list[str] = []
        if sys_root:
            sys32_tar = os.path.join(sys_root, "System32", "tar.exe")
            candidates.append(sys32_tar)
        which_tar = find_binary("tar")
        if which_tar and which_tar not in candidates:
            candidates.append(which_tar)
        for cand in candidates:
            if _is_executable_file(cand, windows=True) and _is_libarchive_tar_binary(cand):
                return cand
    return None


def has_ffmpeg() -> bool:
    return find_binary("ffmpeg") is not None


def detect_js_runtimes(force_refresh: bool = False) -> dict[str, dict[str, str]]:
    """Discover JS runtimes (deno/node/bun/quickjs) across venv, user tool managers, and PATH."""
    global _JS_RUNTIMES_CACHE
    win = _on_windows()
    cache_sig = (win, str(getattr(sys, "_MEIPASS", "") or ""), str(sys.executable))
    now = time.monotonic()
    with _JS_RUNTIMES_LOCK:
        if (
            not force_refresh
            and _JS_RUNTIMES_CACHE is not None
            and _JS_RUNTIMES_CACHE[1] == cache_sig
            and (now - _JS_RUNTIMES_CACHE[0]) < 30.0
        ):
            return {k: dict(v) for k, v in _JS_RUNTIMES_CACHE[2].items()}

    runtimes: dict[str, dict[str, str]] = {}
    if win:
        userprofile = _host_path(os.environ.get("USERPROFILE") or os.path.expanduser("~"))
        appdata = _host_path(os.environ.get("APPDATA") or (userprofile / "AppData" / "Roaming"))
        localappdata = data_home()
        pf = _host_path(os.environ.get("ProgramFiles") or r"C:\Program Files")
        meipass = getattr(sys, "_MEIPASS", None)
        bin_dirs: list[Path] = []
        if meipass:
            bin_dirs.extend([_host_path(meipass) / "bin", _host_path(meipass)])
        bin_dirs.extend(
            [
                _host_path(sys.executable).parent,
                _host_path(sys.executable).parent / "Scripts",
                _host_path(sys.executable).parent / "bin",
                _host_path(sys.prefix) / "Scripts",
                _host_path(sys.prefix) / "bin",
                localappdata / "aether-dl" / "bin",
                userprofile / ".deno" / "bin",
                userprofile / ".bun" / "bin",
                appdata / "fnm" / "aliases" / "default",
                appdata / "fnm",
                localappdata / "fnm_multishells",
                localappdata / "Volta" / "bin",
                pf / "nodejs",
            ]
        )
        runtime_specs = (
            ("deno", "deno.exe", "deno"),
            ("node", "node.exe", "node"),
            ("bun", "bun.exe", "bun"),
            ("quickjs", "qjs.exe", "qjs"),
        )
        for runtime_name, exe_win, exe_stem in runtime_specs:
            for bdir in bin_dirs:
                cand = bdir / exe_win
                if _is_executable_file(cand, windows=True):
                    runtimes[runtime_name] = {"path": str(cand)}
                    break
            if runtime_name in runtimes:
                continue
            found = find_binary(exe_stem)
            if found:
                runtimes[runtime_name] = {"path": found}
    else:
        home = _host_path(os.path.expanduser("~"))
        bin_dirs = [
            _host_path(sys.executable).parent,
            _host_path(sys.prefix) / "bin",
            home / ".deno" / "bin",
            home / ".bun" / "bin",
            home / ".volta" / "bin",
            home / ".local" / "share" / "mise" / "shims",
            home / ".asdf" / "shims",
            home / ".local" / "share" / "fnm" / "aliases" / "default" / "bin",
            home / ".local" / "bin",
        ]
        for runtime_name, exe_name in (
            ("deno", "deno"),
            ("node", "node"),
            ("bun", "bun"),
            ("quickjs", "qjs"),
        ):
            for bdir in bin_dirs:
                cand = bdir / exe_name
                if cand.is_file() and os.access(cand, os.X_OK):
                    runtimes[runtime_name] = {"path": str(cand)}
                    break
            if runtime_name in runtimes:
                continue
            found = find_binary(exe_name)
            if found:
                runtimes[runtime_name] = {"path": found}

    if "deno" not in runtimes:
        try:
            import deno as _deno_pkg  # type: ignore[import-not-found]

            find_deno_fn = getattr(_deno_pkg, "find_deno_bin", None)
            if callable(find_deno_fn):
                deno_bin = str(find_deno_fn() or "").strip()
                if deno_bin and _is_executable_file(deno_bin, windows=win):
                    runtimes["deno"] = {"path": deno_bin}
        except Exception:  # noqa: BLE001
            pass

    with _JS_RUNTIMES_LOCK:
        _JS_RUNTIMES_CACHE = (time.monotonic(), cache_sig, {k: dict(v) for k, v in runtimes.items()})
    return runtimes


def _strip_win_extended_prefix(raw: str) -> str:
    """Strip Windows `\\\\?\\` / `\\\\?\\UNC\\` extended-length prefixes (Shell APIs reject them)."""
    if raw.startswith("\\\\?\\UNC\\"):
        return "\\\\" + raw[len("\\\\?\\UNC\\") :]
    if raw.startswith("\\\\?\\") and len(raw) >= 6 and raw[5] == ":":
        return raw[4:]
    return raw


def _win_short_path_name(win_path: str) -> str:
    """Best-effort Win32 `GetShortPathNameW` lookup returning a stripped 8.3 path (or empty string)."""
    windll = getattr(ctypes, "windll", None)
    if windll is None or not hasattr(windll, "kernel32"):
        return ""
    get_short = getattr(windll.kernel32, "GetShortPathNameW", None)
    if not callable(get_short):
        return ""
    try:
        _bind_win32(get_short, [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32], ctypes.c_uint32)
        needed = int(get_short(win_path, None, 0) or 0)
        if needed <= 0:
            return ""
        buf = ctypes.create_unicode_buffer(needed + 1)
        written = int(get_short(win_path, buf, len(buf)) or 0)
        if 0 < written < len(buf):
            return _strip_win_extended_prefix(buf.value)
    except Exception:  # noqa: BLE001
        return ""
    return ""


def _win_nearest_shell_ancestor(win_path: str) -> str:
    """Walk upward from `win_path` until a `<260`-char ancestor directory path is found."""
    cur = _strip_win_extended_prefix(win_path)
    while len(cur) >= 260:
        parent = ntpath.dirname(cur)
        if not parent or parent == cur:
            return ""
        cur = parent
    return cur


def _normalize_win_shell_path(resolved: Path | str) -> str:
    """Strip `\\\\?\\` extended-length prefixes for Windows Shell APIs and try 8.3 short paths for >=260 chars."""
    raw = str(resolved)
    stripped = _strip_win_extended_prefix(raw)
    if len(stripped) >= 260 and _on_windows():
        lookup_arg = raw if raw.startswith("\\\\?\\") else _win_long_fs_path(Path(stripped))
        short_cand = _win_short_path_name(str(lookup_arg))
        if short_cand and len(short_cand) < 260:
            return short_cand
        if str(lookup_arg) != stripped:
            short_plain = _win_short_path_name(stripped)
            if short_plain and len(short_plain) < 260:
                return short_plain
    return stripped


def _reap_proc_async(proc: subprocess.Popen[Any]) -> None:
    """Reap a detached launcher child process on a background thread so POSIX never accumulates zombies."""
    def _reap() -> None:
        try:
            proc.wait()
        except Exception:  # noqa: BLE001
            pass

    threading.Thread(target=_reap, name="aether-reap-opener", daemon=True).start()


def _win_reveal_via_shell32(win_target: str) -> bool:
    """Highlight `win_target` via Win32 `SHOpenFolderAndSelectItems` (safe with commas; rejects `\\\\?\\` and >=260)."""
    clean_target = _strip_win_extended_prefix(win_target)
    if len(clean_target) >= 260:
        return False
    windll = getattr(ctypes, "windll", None)
    if windll is None or not hasattr(windll, "shell32"):
        return False
    s32 = windll.shell32
    il_create = getattr(s32, "ILCreateFromPathW", None)
    sh_open = getattr(s32, "SHOpenFolderAndSelectItems", None)
    il_free = getattr(s32, "ILFree", None)
    if not (callable(il_create) and callable(sh_open) and callable(il_free)):
        return False
    ole32 = getattr(windll, "ole32", None)
    co_init_ok = False
    try:
        if ole32 is not None and hasattr(ole32, "CoInitializeEx"):
            co_init = _bind_win32(ole32.CoInitializeEx, [ctypes.c_void_p, ctypes.c_uint32], ctypes.c_int32)
            # COINIT_APARTMENTTHREADED = 0x2; S_OK (0) or S_FALSE (1) require matching CoUninitialize
            hr_ci = int(co_init(None, 0x2))
            co_init_ok = hr_ci in (0, 1)
        _bind_win32(il_create, [ctypes.c_wchar_p], ctypes.c_void_p)
        _bind_win32(
            sh_open,
            [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32],
            ctypes.c_int32,
        )
        _bind_win32(il_free, [ctypes.c_void_p], None)
        pidl = il_create(clean_target)
        if not pidl:
            return False
        try:
            hr = int(sh_open(pidl, 0, None, 0))
            return hr >= 0
        finally:
            il_free(pidl)
    except Exception:  # noqa: BLE001
        return False
    finally:
        if co_init_ok and ole32 is not None and hasattr(ole32, "CoUninitialize"):
            try:
                _bind_win32(ole32.CoUninitialize, [], None)()
            except Exception:  # noqa: BLE001
                pass


def _resolve_existing_path(target: Path, exists_path: str | Path) -> Path:
    """Resolve an existing path via its Win32 extended-length handle when needed, with safe fallback."""
    cand = exists_path if isinstance(exists_path, Path) else Path(exists_path)
    try:
        return cand.resolve()
    except OSError:
        try:
            return target.resolve()
        except OSError:
            return cand


def _win_system_exe(*rel_parts: str, fallback: str) -> str:
    """Resolve a built-in Windows executable under %SystemRoot%/%WINDIR% to prevent CWD binary planting."""
    sys_root = (os.environ.get("SystemRoot") or os.environ.get("WINDIR") or "").strip()
    if not sys_root:
        return fallback
    cand = os.path.join(sys_root, *rel_parts)
    if os.path.isfile(cand):
        return cand
    if os.name != "nt" and not os.path.exists(sys_root):
        sep = "\\" if "\\" in sys_root else os.sep
        return sep.join([sys_root.rstrip("\\/"), *rel_parts])
    return fallback


def open_path(path: str | Path) -> bool:
    """Open an existing file or folder with the user's default handler on Windows or Linux."""
    if not str(path).strip():
        return False
    target = Path(path)
    exists_path = _win_long_fs_path(target) if _on_windows() else str(target)
    if not os.path.exists(exists_path):
        return False
    resolved = _resolve_existing_path(target, exists_path)
    if _on_windows():
        win_target = _normalize_win_shell_path(resolved)
        if len(win_target) >= 260:
            ancestor = _win_nearest_shell_ancestor(win_target)
            if not ancestor:
                return False
            win_target = ancestor
        startfile = getattr(os, "startfile", None)
        if callable(startfile):
            try:
                startfile(win_target)
                return True
            except OSError:
                pass
        try:
            subprocess.Popen(
                [_win_system_exe("explorer.exe", fallback="explorer.exe"), win_target],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=CREATE_NO_WINDOW,
            )
            return True
        except OSError:
            return False

    uri = resolved.as_uri()
    try:
        import gi

        from gi.repository import Gio

        if Gio.AppInfo.launch_default_for_uri(uri, None):
            return True
    except Exception:  # noqa: BLE001
        pass
    for cmd in (
        ["xdg-open", uri],
        ["gio", "open", uri],
        ["gnome-open", uri],
        ["kde-open", uri],
        ["kde-open5", uri],
        ["kioclient", "exec", uri],
    ):
        exe = find_binary(cmd[0])
        if exe:
            try:
                proc = subprocess.Popen(
                    [exe, *cmd[1:]],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
                try:
                    rc = proc.wait(timeout=0.15)
                except subprocess.TimeoutExpired:
                    _reap_proc_async(proc)
                    return True
                if rc == 0:
                    return True
            except OSError:
                continue
    return False


def _reveal_via_gdbus(uri: str) -> bool:
    """Invoke `org.freedesktop.FileManager1.ShowItems` via `gdbus` CLI with a 1.5s timeout."""
    gdbus_exe = find_binary("gdbus")
    if not gdbus_exe:
        return False
    safe_uri = uri.replace("'", "%27")
    try:
        res = subprocess.run(
            [
                gdbus_exe,
                "call",
                "--session",
                "--dest",
                "org.freedesktop.FileManager1",
                "--object-path",
                "/org/freedesktop/FileManager1",
                "--method",
                "org.freedesktop.FileManager1.ShowItems",
                f"['{safe_uri}']",
                "",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=1.5,
            check=False,
        )
        return res.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def reveal_in_file_manager(path: str | Path, *, select_dir: bool = False) -> bool:
    """Highlight `path` inside Explorer (`SHOpenFolderAndSelectItems`/`/select,`) on Windows or FileManager1 on Linux."""
    if not str(path).strip():
        return False
    target = Path(path)
    on_win = _on_windows()
    exists_path = _win_long_fs_path(target) if on_win else str(target)
    if not os.path.exists(exists_path):
        parent_exists_path = _win_long_fs_path(target.parent) if on_win else str(target.parent)
        return open_path(target.parent) if os.path.exists(parent_exists_path) else False
    if os.path.isdir(exists_path) and not select_dir:
        return open_path(target)

    resolved = _resolve_existing_path(target, exists_path)
    if on_win:
        win_target = _normalize_win_shell_path(resolved)
        if len(win_target) >= 260:
            ancestor = _win_nearest_shell_ancestor(win_target)
            return open_path(ancestor) if ancestor else False
        # explorer.exe parses commas as argument separators; use Shell32 PIDL API for comma paths.
        if "," in win_target and _win_reveal_via_shell32(win_target):
            return True
        try:
            subprocess.Popen(
                [_win_system_exe("explorer.exe", fallback="explorer.exe"), "/select,", win_target],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=CREATE_NO_WINDOW,
            )
            return True
        except OSError:
            return open_path(target.parent)

    uri = resolved.as_uri()
    gi_missing = False
    try:
        import gi

        from gi.repository import Gio, GLib

        bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
        bus.call_sync(
            "org.freedesktop.FileManager1",
            "/org/freedesktop/FileManager1",
            "org.freedesktop.FileManager1",
            "ShowItems",
            GLib.Variant("(ass)", ([uri], "")),
            None,
            Gio.DBusCallFlags.NONE,
            1500,
            None,
        )
        return True
    except ImportError:
        gi_missing = True
    except Exception:  # noqa: BLE001
        pass

    if gi_missing and _reveal_via_gdbus(uri):
        return True
    return open_path(target.parent)


def reveal_in_folder(path: str | Path) -> bool:
    """Backward-compatible alias for `reveal_in_file_manager`."""
    return reveal_in_file_manager(path)


def open_external_url(url: str) -> None:
    """Open an `http://` or `https://` URL in the user's default system browser on Linux or Windows."""
    ext_url = str(url or "").strip()
    if not ext_url.lower().startswith(("http://", "https://")):
        raise ValueError("Only http:// or https:// URLs can be opened in browser")
    if _on_windows():
        startfile = getattr(os, "startfile", None)
        if callable(startfile):
            try:
                startfile(ext_url)
                return
            except OSError:
                pass
        if webbrowser.open(ext_url):
            return
        raise RuntimeError("No browser launcher available on Windows")
    opener = _safe_which("xdg-open") or _safe_which("gio")
    if not opener:
        raise RuntimeError("No browser launcher found (xdg-open missing)")
    cmd = [opener, "open", ext_url] if Path(opener).name == "gio" else [opener, ext_url]
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    _reap_proc_async(proc)
