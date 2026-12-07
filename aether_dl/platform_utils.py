# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Cross-platform (Linux + Windows) helpers: user dirs, external tool discovery, file reveal & process trees."""

from __future__ import annotations

import ctypes
import os
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path, PosixPath
from typing import Any


def _host_path(raw: str | Path) -> Path:
    """Instantiate a concrete Path safely even when `os.name == 'nt'` is simulated on POSIX."""
    if os.name == "nt" and "nt" not in sys.builtin_module_names:
        return PosixPath(raw)
    return Path(raw)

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


def _bind_win32(fn: Any, argtypes: list[Any], restype: Any) -> Any:
    """Assign explicit 64-bit-safe `.argtypes` and `.restype` onto a Win32 ctypes callable (mock-safe)."""
    try:
        fn.argtypes = argtypes
        fn.restype = restype
    except (AttributeError, TypeError):
        pass
    return fn


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_uint32),
        ("Data2", ctypes.c_uint16),
        ("Data3", ctypes.c_uint16),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class _WinOverlapped(ctypes.Structure):
    """Process-wide Win32 OVERLAPPED struct shared by `downloader` and `mega_engine` `WriteFile`/`ReadFile`."""

    _fields_ = [
        ("Internal", ctypes.c_size_t),
        ("InternalHigh", ctypes.c_size_t),
        ("Offset", ctypes.c_uint32),
        ("OffsetHigh", ctypes.c_uint32),
        ("hEvent", ctypes.c_void_p),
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
    if proc is None or proc.poll() is not None:
        return
    wait_s = max(0.2, float(timeout))
    if _on_windows():
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=max(0.5, wait_s),
                check=False,
                creationflags=CREATE_NO_WINDOW,
            )
        except Exception:  # noqa: BLE001
            pass
        if proc.poll() is None:
            try:
                proc.kill()
            except Exception:  # noqa: BLE001
                pass
        try:
            proc.wait(timeout=wait_s)
        except Exception:  # noqa: BLE001
            pass
        return

    killpg = getattr(os, "killpg", None)
    sigterm = getattr(signal, "SIGTERM", 15)
    sigkill = getattr(signal, "SIGKILL", 9)
    try:
        if callable(killpg):
            killpg(proc.pid, sigterm)
        else:
            proc.terminate()
    except ProcessLookupError:
        return
    except Exception:  # noqa: BLE001
        try:
            proc.terminate()
        except Exception:  # noqa: BLE001
            pass
    try:
        proc.wait(timeout=wait_s)
        return
    except Exception:  # noqa: BLE001
        pass
    try:
        if callable(killpg):
            killpg(proc.pid, sigkill)
        else:
            proc.kill()
    except Exception:  # noqa: BLE001
        try:
            proc.kill()
        except Exception:  # noqa: BLE001
            pass
    try:
        proc.wait(timeout=0.5)
    except Exception:  # noqa: BLE001
        pass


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
_WIN_REG_TOOLS_CACHE: tuple[float, tuple[Any, ...], list[Path]] | None = None


def _windows_registry_tool_dirs() -> list[Path]:
    """Discover 7-Zip and WinRAR install directories registered in the Windows Registry."""
    global _WIN_REG_TOOLS_CACHE
    if not _on_windows():
        return []
    try:
        import winreg  # type: ignore[import-not-found]
    except ImportError:
        return []

    cache_key = (
        id(winreg),
        os.environ.get("SystemRoot", ""),
        os.environ.get("ProgramFiles", ""),
        os.environ.get("ProgramFiles(x86)", ""),
    )
    now_mono = time.monotonic()
    with _WIN_REG_CACHE_LOCK:
        if (
            _WIN_REG_TOOLS_CACHE is not None
            and _WIN_REG_TOOLS_CACHE[1] == cache_key
            and (now_mono - _WIN_REG_TOOLS_CACHE[0]) < 30.0
        ):
            return list(_WIN_REG_TOOLS_CACHE[2])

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
        _WIN_REG_TOOLS_CACHE = (time.monotonic(), cache_key, list(found))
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

    dirs.extend(_windows_registry_tool_dirs())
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
    return dirs


def _is_executable_file(path: str | Path, *, windows: bool) -> bool:
    p = str(path)
    if not os.path.isfile(p):
        return False
    if windows and p.lower().endswith((".exe", ".cmd", ".bat", ".com")):
        return True
    return os.access(p, os.X_OK)


def _safe_which(cmd: str) -> str | None:
    """Call `shutil.which(cmd)` safely even when `sys.platform == 'win32'` is simulated on POSIX (`_winapi is None`)."""
    try:
        return shutil.which(cmd)
    except AttributeError:
        for entry in (os.environ.get("PATH") or "").split(os.pathsep):
            if not entry:
                continue
            cand = os.path.join(entry, cmd)
            if os.path.isfile(cand) and (cmd.lower().endswith((".exe", ".cmd", ".bat", ".com")) or os.access(cand, os.X_OK)):
                return cand
        return None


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
        names = [name] if has_ext else [f"{name}.exe", name]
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


def _normalize_win_shell_path(resolved: Path) -> str:
    """Strip `\\\\?\\` extended-length prefix for <260-char paths so `explorer.exe /select,` highlights properly."""
    raw = str(resolved)
    if raw.startswith("\\\\?\\UNC\\"):
        cand = "\\\\" + raw[len("\\\\?\\UNC\\") :]
        if len(cand) < 260:
            return cand
    elif raw.startswith("\\\\?\\") and len(raw) >= 6 and raw[5] == ":":
        cand = raw[4:]
        if len(cand) < 260:
            return cand
    return raw


def open_path(path: str | Path) -> bool:
    """Open an existing file or folder with the user's default handler on Windows or Linux."""
    if not str(path).strip():
        return False
    target = Path(path)
    if not target.exists():
        return False
    resolved = target.resolve()
    if _on_windows():
        win_target = _normalize_win_shell_path(resolved)
        startfile = getattr(os, "startfile", None)
        if callable(startfile):
            try:
                startfile(win_target)
                return True
            except OSError:
                return False
        try:
            subprocess.Popen(
                ["explorer.exe", win_target],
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
                if proc.poll() is None or proc.returncode == 0:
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


def reveal_in_file_manager(path: str | Path) -> bool:
    """Highlight `path` inside Explorer (`/select,`) on Windows or FileManager1 D-Bus on Linux."""
    if not str(path).strip():
        return False
    target = Path(path)
    if not target.exists():
        return open_path(target.parent) if target.parent.exists() else False
    if target.is_dir():
        return open_path(target)

    resolved = target.resolve()
    if _on_windows():
        win_target = _normalize_win_shell_path(resolved)
        try:
            subprocess.Popen(
                ["explorer.exe", f"/select,{win_target}"],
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
