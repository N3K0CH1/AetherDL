# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""BitTorrent metadata parser and multi-backend engines (libtorrent-rasterbar, qBittorrent, Transmission, rTorrent/libtorrent-rakshasa, aria2c)."""

from __future__ import annotations

import atexit
import base64
import contextlib
import ctypes
import ctypes.util
import glob
import hashlib
import json
import os
import re
import secrets
import select
import shutil
import signal
import site
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import weakref
import xmlrpc.client
from collections import deque
from concurrent.futures import ThreadPoolExecutor
import ntpath
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, quote, unquote, urlparse

try:
    import pty
except ImportError:  # pragma: no cover - unavailable on Windows
    pty = None  # type: ignore[assignment]
try:
    import resource
except ImportError:  # pragma: no cover - unavailable on Windows
    resource = None  # type: ignore[assignment]

import httpx

from . import net_utils as _net_utils
from .models import GrabbedItem
from .net_utils import infer_category, sanitize_filename
from .platform_utils import (
    data_home as _platform_data_home,
    find_binary as _platform_find_binary,
    search_prefixes as _platform_search_prefixes,
)


DEFAULT_DHT_ENTRY_POINT = "dht.libtorrent.org:25401"
DHT_BOOTSTRAP_ROUTERS: tuple[tuple[str, int], ...] = (
    ("dht.libtorrent.org", 25401),
    ("router.bittorrent.com", 6881),
    ("dht.transmissionbt.com", 6881),
)
# Curated high-uptime public trackers (kept concise to avoid magnet bloat & dead tracker timeouts)
DEFAULT_PUBLIC_TRACKERS: tuple[str, ...] = (
    "udp://tracker.opentrackr.org:1337/announce",
    "http://tracker.opentrackr.org:1337/announce",
    "udp://open.stealth.si:80/announce",
    "udp://exodus.desync.com:6969/announce",
    "udp://open.demonii.com:1337/announce",
    "udp://tracker.torrent.eu.org:451/announce",
    "udp://tracker.dler.org:6969/announce",
    "udp://tracker.qu.ax:6969/announce",
    "udp://explodie.org:6969/announce",
    "udp://p4p.arenabg.com:1337/announce",
    "http://nyaa.tracker.wf:7777/announce",
    "https://tracker.gbitt.info:443/announce",
    "udp://tracker.openbittorrent.com:6969/announce",
    "udp://open.tracker.cl:1337/announce",
    "udp://tracker.tiny-vps.com:6969/announce",
)


TORRENT_ENGINE_PRIORITY: tuple[str, ...] = (
    "libtorrent",
    "qbittorrent",
    "transmission",
    "rtorrent",
    "aria2c",
)
VALID_TORRENT_ENGINES: tuple[str, ...] = ("auto", *TORRENT_ENGINE_PRIORITY)

_VERSION_CACHE_LOCK = threading.Lock()
_BINARY_VERSION_CACHE: dict[tuple[str, int, str], str] = {}
_LIBTORRENT_IMPORT_LOCK = threading.Lock()
_LIBTORRENT_IMPORT_FAILED = False
_WIN_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
_WIN_CREATE_NEW_PROCESS_GROUP = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
_WIN_LOCK_RETRY_DELAYS: tuple[float, ...] = (0.02, 0.04, 0.08, 0.15, 0.25)


def _popen_daemon_kwargs() -> dict[str, Any]:
    """Return Popen kwargs for isolated background daemon processes without flashing console windows."""
    if os.name == "nt":
        return {"creationflags": _WIN_CREATE_NO_WINDOW | _WIN_CREATE_NEW_PROCESS_GROUP}
    return {"start_new_session": True}


def _terminate_daemon_proc(proc: subprocess.Popen[bytes] | None, *, grace_timeout: float = 1.5) -> None:
    """Terminate a BitTorrent child daemon cleanly on both POSIX and Windows."""
    if proc is None:
        return
    if proc.poll() is None:
        try:
            proc.terminate()
            proc.wait(timeout=grace_timeout)
        except Exception:
            pass
    if proc.poll() is None:
        if os.name == "nt":
            try:
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=3.0,
                    check=False,
                    creationflags=_WIN_CREATE_NO_WINDOW,
                )
            except Exception:
                pass
        if proc.poll() is None:
            try:
                proc.kill()
            except Exception:
                pass
        try:
            proc.wait(timeout=1.0)
        except Exception:
            pass


def _search_prefixes() -> list[str]:
    """Return deduplicated existing filesystem prefixes for distro, Homebrew, Nix, Guix & user installs."""
    return _platform_search_prefixes()


def _safe_which(cmd: str) -> str | None:
    """Lookup `cmd` on PATH safely even under simulated `sys.platform == 'win32'` on Python 3.13+/3.15 POSIX."""
    try:
        return shutil.which(cmd)
    except AttributeError:
        return None


def _safe_find_library(name: str) -> str | None:
    """Invoke `ctypes.util.find_library` safely under simulated `sys.platform == 'win32'` on POSIX."""
    if sys.platform == "win32" and getattr(shutil, "_winapi", None) is None:
        return None
    try:
        return ctypes.util.find_library(name)
    except (AttributeError, OSError):
        return None


def _find_binary(name: str) -> str | None:
    """Locate an executable on PATH or inside Homebrew, Nix, Guix, ~/.local, Snap, or Flatpak prefixes."""
    found = _platform_find_binary(name)
    if found:
        return found
    if os.name == "nt" and name and not name.lower().endswith(".exe"):
        exe_name = f"{name}.exe"
        found_exe = _platform_find_binary(exe_name) or _safe_which(exe_name)
        if found_exe:
            return found_exe
        win_dirs: list[str] = []
        for env_key in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"):
            raw_env = (os.environ.get(env_key) or "").strip()
            if raw_env:
                win_dirs.extend(
                    [
                        os.path.join(raw_env, "qBittorrent"),
                        os.path.join(raw_env, "Transmission"),
                        os.path.join(raw_env, "aria2"),
                        os.path.join(raw_env, "aether-dl", "bin"),
                        os.path.join(raw_env, "Microsoft", "WinGet", "Links"),
                    ]
                )
        for wdir in win_dirs:
            cand = os.path.join(wdir, exe_name)
            if os.path.isfile(cand):
                return cand
    return None


def _find_qbittorrent_binary() -> str | None:
    cand = _find_binary("qbittorrent-nox")
    if cand or os.name != "nt":
        return cand
    return _find_binary("qbittorrent")


def _supports_extent_falloc(path: Path | str | None = None) -> bool:
    """Return True if the filesystem at `path` supports instant extent falloc (ext4/xfs/btrfs/f2fs)."""
    if sys.platform != "linux" or os.name == "nt":
        return False
    try:
        target = Path(path or Path.home()).resolve()
        while not target.exists() and target != target.parent:
            target = target.parent
        best_mp = ""
        best_fs = ""
        with open("/proc/mounts", "r", encoding="utf-8", errors="ignore") as fp:
            for line in fp:
                parts = line.split()
                if len(parts) < 3:
                    continue
                mp = parts[1].replace("\\040", " ")
                fstype = parts[2].lower()
                if (str(target) == mp or str(target).startswith(mp.rstrip("/") + "/")) and len(mp) >= len(best_mp):
                    best_mp = mp
                    best_fs = fstype
        return best_fs in ("ext4", "xfs", "btrfs", "f2fs", "ocfs2", "gfs2")
    except OSError:
        return False


def _import_libtorrent() -> Any | None:
    """Import python-libtorrent (libtorrent-rasterbar) across distro, Homebrew, Nix & user paths."""
    global _LIBTORRENT_IMPORT_FAILED
    if "libtorrent" in sys.modules:
        return sys.modules["libtorrent"]
    try:
        import libtorrent  # type: ignore[import-untyped]

        return libtorrent
    except (ImportError, OSError):
        pass
    with _LIBTORRENT_IMPORT_LOCK:
        if "libtorrent" in sys.modules:
            return sys.modules["libtorrent"]
        if _LIBTORRENT_IMPORT_FAILED:
            return None

        ver = f"{sys.version_info.major}.{sys.version_info.minor}"
        abi_tag = f"cpython-{sys.version_info.major}{sys.version_info.minor}"

        raw_dirs: list[str] = []
        py_path = os.environ.get("PYTHONPATH", "").strip()
        if py_path:
            raw_dirs.extend(p for p in py_path.split(os.pathsep) if p)
        try:
            usr_site = site.getusersitepackages()
            if isinstance(usr_site, str) and usr_site:
                raw_dirs.append(usr_site)
        except Exception:
            pass
        try:
            sys_sites = site.getsitepackages()
            if isinstance(sys_sites, list):
                raw_dirs.extend(s for s in sys_sites if isinstance(s, str) and s)
        except Exception:
            pass

        for prefix in _search_prefixes():
            if os.name == "nt":
                raw_dirs.extend(
                    [
                        os.path.join(prefix, "Lib", "site-packages"),
                        os.path.join(prefix, "site-packages"),
                    ]
                )
            else:
                raw_dirs.extend(
                    [
                        f"{prefix}/lib/python{ver}/site-packages",
                        f"{prefix}/lib64/python{ver}/site-packages",
                        f"{prefix}/lib/python{ver}/dist-packages",
                        f"{prefix}/lib64/python{ver}/dist-packages",
                        f"{prefix}/lib/python3/dist-packages",
                        f"{prefix}/lib64/python3/dist-packages",
                        f"{prefix}/opt/libtorrent-rasterbar/lib/python{ver}/site-packages",
                    ]
                )
                raw_dirs.extend(glob.glob(f"{prefix}/lib/*-linux-gnu/python{ver}/site-packages"))
                raw_dirs.extend(glob.glob(f"{prefix}/lib/*-linux-gnu/python{ver}/dist-packages"))
                raw_dirs.extend(glob.glob(f"{prefix}/Cellar/libtorrent-rasterbar/*/lib/python{ver}/site-packages"))

        seen: set[str] = set()
        for path_str in raw_dirs:
            norm = os.path.normpath(path_str)
            if norm in seen or norm in sys.path or not os.path.isdir(norm):
                continue
            seen.add(norm)
            has_pkg = os.path.isfile(os.path.join(norm, "libtorrent", "__init__.py"))
            has_ext = (
                bool(glob.glob(os.path.join(norm, "libtorrent*.pyd")))
                if os.name == "nt"
                else any(
                    (
                        abi_tag in os.path.basename(fname)
                        or ".abi3.so" in os.path.basename(fname)
                        or os.path.basename(fname) == "libtorrent.so"
                    )
                    for fname in glob.glob(os.path.join(norm, "libtorrent*.so"))
                )
            )
            if has_pkg or has_ext:
                sys.path.append(norm)
                try:
                    import libtorrent  # type: ignore[import-untyped]

                    return libtorrent
                except (ImportError, OSError):
                    try:
                        sys.path.remove(norm)
                    except ValueError:
                        pass
        _LIBTORRENT_IMPORT_FAILED = True
        return None


def detect_system_libtorrent_libs() -> dict[str, bool]:
    """Detect C++ shared libraries for libtorrent-rasterbar and libtorrent-rakshasa across prefixes."""
    if os.name == "nt" or sys.platform == "win32":
        rasterbar_dll = bool(
            _safe_find_library("torrent-rasterbar")
            or _safe_find_library("libtorrent-rasterbar")
        )
        return {"rasterbar_so": rasterbar_dll, "rakshasa_so": False}
    rasterbar_so = bool(_safe_find_library("torrent-rasterbar"))
    rakshasa_so = False

    lib_dirs: list[str] = []
    ld_env = os.environ.get("LD_LIBRARY_PATH", "").strip()
    if ld_env:
        lib_dirs.extend(p for p in ld_env.split(os.pathsep) if p)
    for prefix in _search_prefixes():
        lib_dirs.extend(
            [
                f"{prefix}/lib",
                f"{prefix}/lib64",
                f"{prefix}/opt/libtorrent-rasterbar/lib",
            ]
        )
        lib_dirs.extend(glob.glob(f"{prefix}/lib/*-linux-gnu"))

    seen: set[str] = set()
    for ldir in lib_dirs:
        norm = os.path.normpath(ldir)
        if norm in seen or not os.path.isdir(norm):
            continue
        seen.add(norm)
        if not rasterbar_so and glob.glob(os.path.join(norm, "libtorrent-rasterbar.so*")):
            rasterbar_so = True
        if not rakshasa_so and glob.glob(os.path.join(norm, "libtorrent.so*")):
            rakshasa_so = True
        if rasterbar_so and rakshasa_so:
            break

    if not rakshasa_so:
        found_lt = ctypes.util.find_library("torrent")
        if found_lt and "rasterbar" not in found_lt.lower():
            rakshasa_so = True
    return {"rasterbar_so": rasterbar_so, "rakshasa_so": rakshasa_so}


def has_aria2c() -> bool:
    return _find_binary("aria2c") is not None


def has_libtorrent() -> bool:
    return _import_libtorrent() is not None


def has_qbittorrent() -> bool:
    return _find_qbittorrent_binary() is not None


def has_transmission() -> bool:
    return _find_binary("transmission-daemon") is not None


def has_rtorrent() -> bool:
    if os.name == "nt" or pty is None:
        return False
    return _find_binary("rtorrent") is not None


def has_torrent_engine() -> bool:
    return (
        has_libtorrent()
        or has_qbittorrent()
        or has_transmission()
        or has_rtorrent()
        or has_aria2c()
    )


def _probe_binary_version(cmd: list[str], fallback: str = "Installed") -> str:
    """Run a fast CLI version probe once and cache its parsed version string keyed by binary mtime."""
    exe = cmd[0]
    path = _find_qbittorrent_binary() if (exe == "qbittorrent-nox" and os.name == "nt") else _find_binary(exe)
    if not path:
        return "Not installed"
    try:
        mtime_ns = os.stat(path).st_mtime_ns
    except OSError:
        mtime_ns = 0
    cache_key = (path, mtime_ns, " ".join(cmd[1:]))
    with _VERSION_CACHE_LOCK:
        cached = _BINARY_VERSION_CACHE.get(cache_key)
    if cached is not None:
        return cached
    ver = fallback
    run_kw: dict[str, Any] = {}
    if os.name == "nt":
        run_kw["creationflags"] = _WIN_CREATE_NO_WINDOW
    try:
        res = subprocess.run(
            [path, *cmd[1:]],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
            **run_kw,
        )
        out = "\n".join(part for part in (res.stdout, res.stderr) if part)
        first = next((ln.strip() for ln in out.splitlines() if ln.strip()), "")
        m = re.search(r"(\d+\.\d+(?:\.\d+)*)", out)
        if m:
            ver = m.group(1)
        elif first:
            ver = first[:40]
    except Exception:
        ver = fallback
    with _VERSION_CACHE_LOCK:
        _BINARY_VERSION_CACHE[cache_key] = ver
    return ver


def detect_torrent_engines(preferred: str = "auto", *, force_refresh: bool = False) -> dict[str, Any]:
    """Probe all supported BitTorrent variants and determine best + active engine."""
    global _LIBTORRENT_IMPORT_FAILED
    if force_refresh:
        with _LIBTORRENT_IMPORT_LOCK:
            _LIBTORRENT_IMPORT_FAILED = False
    pref = (preferred or "auto").strip().lower()
    if pref not in VALID_TORRENT_ENGINES:
        pref = "auto"

    sys_libs = detect_system_libtorrent_libs()

    lt_avail = has_libtorrent()
    lt_mod = _import_libtorrent() if lt_avail else None
    lt_ver = f"v{getattr(lt_mod, '__version__', 'installed')}" if lt_avail else "Not installed"

    qb_avail = has_qbittorrent()
    qb_ver = _probe_binary_version(["qbittorrent-nox", "--version"]) if qb_avail else "Not installed"

    tr_avail = has_transmission()
    tr_ver = _probe_binary_version(["transmission-daemon", "--version"]) if tr_avail else "Not installed"

    rt_avail = has_rtorrent()
    rt_ver = _probe_binary_version(["rtorrent", "-h"]) if rt_avail else "Not installed"

    aria_avail = has_aria2c()
    aria_ver = _probe_binary_version(["aria2c", "--version"]) if aria_avail else "Not installed"

    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}"
    lt_note = (
        f"C++ libtorrent-rasterbar detected (no matching Python {py_ver} bindings — install python3-libtorrent or pip install libtorrent)"
        if (not lt_avail and sys_libs["rasterbar_so"])
        else "In-process libtorrent-rasterbar Python bindings (uTP, UPnP/NAT-PMP, DHT, PEX)"
    )
    is_win = os.name == "nt"
    rt_note = (
        "Not available on Windows (requires POSIX PTY & Unix domain SCGI sockets)"
        if is_win
        else (
            "C++ libtorrent-rakshasa library found; install rtorrent to use it as the BitTorrent backend"
            if (not rt_avail and sys_libs["rakshasa_so"])
            else "Native libtorrent-rakshasa engine via isolated rTorrent SCGI XML-RPC"
        )
    )

    specs: list[dict[str, Any]] = [
        {
            "id": "libtorrent",
            "name": "libtorrent (rasterbar)",
            "short_name": "libtorrent-rasterbar",
            "family": "libtorrent-rasterbar",
            "available": lt_avail,
            "version": lt_ver,
            "note": lt_note,
            "install_hint": (
                "pip install libtorrent"
                if is_win
                else "sudo pacman -S libtorrent-rasterbar / sudo apt install python3-libtorrent / pip install libtorrent"
            ),
        },
        {
            "id": "qbittorrent",
            "name": "qBittorrent (libtorrent-rasterbar)",
            "short_name": "qBittorrent",
            "family": "libtorrent-rasterbar",
            "available": qb_avail,
            "version": qb_ver,
            "note": "Headless qBittorrent daemon powered by libtorrent-rasterbar (uTP, UPnP, DHT, PEX)",
            "install_hint": (
                "winget install qBittorrent.qBittorrent"
                if is_win
                else "sudo pacman -S qbittorrent-nox / sudo apt install qbittorrent-nox"
            ),
        },
        {
            "id": "transmission",
            "name": "Transmission Daemon",
            "short_name": "Transmission",
            "family": "libtransmission",
            "available": tr_avail,
            "version": tr_ver,
            "note": "Transmission RPC daemon with uTP, UPnP/NAT-PMP, DHT, and PEX",
            "install_hint": (
                "winget install Transmission.Transmission"
                if is_win
                else "sudo pacman -S transmission-cli / sudo apt install transmission-daemon"
            ),
        },
        {
            "id": "rtorrent",
            "name": "rTorrent (libtorrent-rakshasa)",
            "short_name": "rTorrent (rakshasa)",
            "family": "libtorrent-rakshasa",
            "available": rt_avail,
            "version": rt_ver,
            "note": rt_note,
            "install_hint": (
                "Linux / POSIX only"
                if is_win
                else "sudo pacman -S rtorrent / sudo apt install rtorrent / sudo dnf install rtorrent"
            ),
        },
        {
            "id": "aria2c",
            "name": "aria2c RPC",
            "short_name": "aria2c",
            "family": "aria2",
            "available": aria_avail,
            "version": aria_ver,
            "note": "Lightweight aria2c BitTorrent JSON-RPC fallback",
            "install_hint": (
                "winget install Aria2.Aria2"
                if is_win
                else "sudo pacman -S aria2 / sudo apt install aria2 / sudo dnf install aria2"
            ),
        },
    ]

    best_engine = next((e["id"] for e in specs if e["available"]), "none")
    avail_ids = {e["id"] for e in specs if e["available"]}
    active_engine = pref if (pref != "auto" and pref in avail_ids) else best_engine

    for e in specs:
        e["recommended"] = e["id"] == best_engine
        e["active"] = e["id"] == active_engine

    return {
        "engines": specs,
        "best_engine": best_engine,
        "active_engine": active_engine,
        "preferred": pref,
        "system_libs": sys_libs,
    }


def resolve_torrent_engine_id(preferred: str = "auto") -> str:
    """Return the engine ID to use given user preference and installed backends."""
    return str(detect_torrent_engines(preferred).get("active_engine") or "none")


def _safe_host_path(*parts: str | os.PathLike[str]) -> Path:
    """Construct a host-compatible Path even when tests mock `os.name = 'nt'` on POSIX."""
    str_parts = [os.fspath(p) for p in parts]
    if "nt" not in sys.builtin_module_names:
        from pathlib import PosixPath

        return PosixPath(*str_parts)
    return Path(*str_parts)


def _safe_rmtree(path: Path | str, *, retries: int = 6, delay: float = 0.04) -> None:
    """Remove a daemon temp/config directory tree, clearing read-only bits and retrying brief Windows file locks."""
    if not path:
        return
    target = path if isinstance(path, Path) else _safe_host_path(path)

    def _clear_readonly(func: Callable[..., Any], failed_path: str, _exc: Any) -> None:
        try:
            os.chmod(failed_path, stat.S_IWRITE | stat.S_IREAD)
            func(failed_path)
        except OSError:
            pass

    attempts = max(1, int(retries))
    for attempt in range(attempts):
        if not target.exists() and not target.is_symlink():
            return
        try:
            if sys.version_info >= (3, 12):
                shutil.rmtree(target, onexc=_clear_readonly)
            else:
                shutil.rmtree(target, onerror=_clear_readonly)
            return
        except FileNotFoundError:
            return
        except (PermissionError, OSError):
            if attempt + 1 < attempts:
                time.sleep(delay)
            else:
                shutil.rmtree(target, ignore_errors=True)


def _strip_win_extended_prefix(path_str: str) -> str:
    if path_str.startswith("\\\\?\\UNC\\"):
        return "\\\\" + path_str[8:]
    if path_str.startswith("\\\\?\\"):
        return path_str[4:]
    return path_str


def _normalize_daemon_save_dir(save_dir: str | Path) -> str:
    """Format `save_dir` cleanly as a resolved OS path for external BitTorrent RPC daemons on Windows & POSIX."""
    raw = os.fspath(save_dir).strip()
    if not raw:
        raw = os.fspath(_safe_host_path(".").resolve())
    is_win_drive_or_unc = bool(re.match(r"^[A-Za-z]:[\\/]", raw) or raw.startswith("\\\\") or raw.startswith("\\\\?\\"))
    if os.name == "nt" and "nt" not in sys.builtin_module_names and is_win_drive_or_unc:
        return ntpath.normpath(_strip_win_extended_prefix(raw))
    resolved = os.fspath(_safe_host_path(raw).expanduser().resolve())
    if os.name == "nt":
        resolved = _strip_win_extended_prefix(resolved)
        if is_win_drive_or_unc or "nt" in sys.builtin_module_names:
            resolved = ntpath.normpath(resolved)
    return resolved


def _resolve_local_torrent_path(url_or_path: str) -> Path:
    """Resolve a local .torrent filesystem path or `file://` URI cleanly across Windows and Linux."""
    raw = str(url_or_path or "").strip()
    if raw.lower().startswith("file:"):
        parsed = urlparse(raw)
        netloc = unquote(parsed.netloc or "")
        path_part = unquote(parsed.path or "")
        if re.match(r"^[A-Za-z]:$", netloc):
            win_p = f"{netloc}{path_part}"
            return _safe_host_path(ntpath.normpath(win_p) if os.name == "nt" else win_p)
        if re.match(r"^/[A-Za-z][:|][\\/]", path_part):
            win_p = f"{path_part[1]}:{path_part[3:]}"
            return _safe_host_path(ntpath.normpath(win_p) if os.name == "nt" else win_p)
        if netloc and netloc.lower() != "localhost":
            unc_p = f"\\\\{netloc}{path_part.replace('/', '\\')}" if os.name == "nt" else f"//{netloc}{path_part}"
            return _safe_host_path(unc_p)
        return _safe_host_path(path_part)
    if os.name == "nt" and re.match(r"^/[A-Za-z]:[\\/]", raw):
        raw = raw[1:]
    return _safe_host_path(raw)


def _cache_dir() -> Path:
    if os.name == "nt":
        raw_local = (os.environ.get("LOCALAPPDATA") or "").strip()
        base = _safe_host_path(raw_local) if raw_local else (_safe_host_path(os.path.expanduser("~"), "AppData", "Local"))
        cache_dir = base / "aether-dl" / "cache"
    else:
        raw_xdg = (os.environ.get("XDG_CACHE_HOME") or "").strip()
        base = _safe_host_path(raw_xdg) if raw_xdg else (_safe_host_path(os.path.expanduser("~"), ".cache"))
        cache_dir = base / "aether-dl"
    cache_dir.mkdir(parents=True, exist_ok=True)
    return cache_dir


def _dht_file_path() -> Path:
    return _cache_dir() / "aria2-dht.dat"


def _lt_dht_state_path() -> Path:
    return _cache_dir() / "libtorrent-dht.dat"


def _tr_dht_cache_path() -> Path:
    return _cache_dir() / "transmission-dht.dat"


def _qb_dht_cache_path() -> Path:
    return _cache_dir() / "qbittorrent-dht.dat"


def _rt_dht_cache_path() -> Path:
    return _cache_dir() / "rtorrent-dht.cache"


def _atomic_write_bytes(dest: Path, data: bytes, *, mode: int | None = None) -> None:
    """Write bytes atomically using a PID/TID-unique temp filename in the same directory."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.parent / f".{dest.name}.{os.getpid()}.{threading.get_ident()}.tmp"
    try:
        tmp.write_bytes(data)
        if mode is not None and os.name != "nt":
            try:
                os.chmod(tmp, mode)
            except OSError:
                pass
        for delay in (*_WIN_LOCK_RETRY_DELAYS, None):
            try:
                os.replace(tmp, dest)
                break
            except PermissionError:
                if delay is None:
                    raise
                time.sleep(delay)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _torrents_store_dir() -> Path:
    tdir = _safe_host_path(_platform_data_home()) / "aether-dl" / "torrents"
    tdir.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(tdir, 0o700)
        except OSError:
            pass
    return tdir


def save_torrent_bytes_to_disk(raw: bytes, info_hash: str = "", *, overwrite: bool = True) -> str:
    """Persist raw .torrent bytes to disk (0o600) and return a lightweight torrent-file://<path> URI."""
    h = (info_hash or "").strip().lower()
    if not h:
        try:
            h = str(parse_torrent_bytes(raw).get("info_hash") or "").lower()
        except Exception:
            h = hashlib.sha1(raw).hexdigest()
    safe_h = re.sub(r"[^a-f0-9]", "", h) or hashlib.sha1(raw).hexdigest()
    dest = _torrents_store_dir() / f"{safe_h}.torrent"
    if not overwrite and dest.is_file():
        return f"torrent-file://{dest}"
    _atomic_write_bytes(dest, raw, mode=0o600)
    return f"torrent-file://{dest}"


MAX_MAGNET_TORRENT_BYTES = 32 * 1024 * 1024  # 32 MiB cap matching local/HTTP .torrent imports
_MAX_TORRENT_B64_CHARS = ((MAX_MAGNET_TORRENT_BYTES + 2) // 3) * 4 + 64


def _read_bounded_torrent_bytes(path: Path, max_bytes: int = MAX_MAGNET_TORRENT_BYTES) -> bytes:
    """Read at most `max_bytes` from a local `.torrent` file, raising ValueError before oversized allocation."""
    st = path.stat()
    if st.st_size > max_bytes:
        raise ValueError(
            f"Torrent file '{path.name}' exceeds the {max_bytes // (1024 * 1024)} MiB safety limit"
        )
    with open(path, "rb") as fp:
        data = fp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(
            f"Torrent file '{path.name}' exceeds the {max_bytes // (1024 * 1024)} MiB safety limit"
        )
    return data


def load_torrent_b64_from_resolved(resolved_url: str) -> str:
    """Return base64-encoded .torrent bytes from torrent-file://, torrent-b64://, or torrent_b64:."""
    if not resolved_url:
        return ""
    if resolved_url.startswith("torrent-file://"):
        p = _resolve_local_torrent_path(resolved_url[len("torrent-file://") :])
        if p.is_file():
            try:
                raw = _read_bounded_torrent_bytes(p, MAX_MAGNET_TORRENT_BYTES)
            except (OSError, ValueError):
                return ""
            return base64.b64encode(raw).decode("ascii")
        return ""
    if resolved_url.startswith("torrent-b64://"):
        b64_payload = resolved_url[len("torrent-b64://") :].strip()
        return b64_payload if len(b64_payload) <= _MAX_TORRENT_B64_CHARS else ""
    if resolved_url.startswith("torrent_b64:"):
        b64_payload = resolved_url[len("torrent_b64:") :].strip()
        return b64_payload if len(b64_payload) <= _MAX_TORRENT_B64_CHARS else ""
    return ""


def _should_trigger_stall_reannounce(
    meta_times: dict[str, tuple[Any, ...]],
    gid: str,
    peers: int,
    dl_bps: int,
) -> bool:
    """Return True if an active stalled torrent at 0 peers should reannounce with exponential backoff.

    Tuple layout: (added_at, last_reann, attempts, stall_since). `entry[0]` (added_at) is preserved
    immutably so qBittorrent/rTorrent add-grace checks remain accurate across peer recoveries.
    """
    now = time.monotonic()
    entry = meta_times.get(gid)
    if peers > 0 or dl_bps > 0:
        # Peer connectivity recovered: preserve added_at (entry[0]) and reset stall timer & backoff attempts
        if entry is not None:
            meta_times[gid] = (float(entry[0]), 0.0, 0, now)
        return False
    if entry is None:
        meta_times[gid] = (now, 0.0, 0, now)
        return False
    added_at = float(entry[0])
    last_reann = float(entry[1]) if len(entry) >= 2 else 0.0
    attempts = int(entry[2]) if len(entry) >= 3 else (1 if last_reann > 0.0 else 0)
    stall_since = float(entry[3]) if len(entry) >= 4 else added_at
    cooldown = min(300.0, 20.0 * (2 ** min(max(0, attempts - 1), 4)))
    if (now - stall_since) >= 15.0 and (last_reann <= 0.0 or (now - last_reann) >= cooldown):
        meta_times[gid] = (added_at, now, attempts + 1, stall_since)
        return True
    return False


# ---------------- Pure-Python Bencode Parser ----------------

class _RawBencode:
    """Wrapper carrying verbatim pre-encoded bencode bytes (e.g., original info dict)."""

    __slots__ = ("raw",)

    def __init__(self, raw: bytes) -> None:
        self.raw = raw


_MAX_BENCODE_DEPTH = 64
_REAL_HTTPX_CLIENT_CLS = httpx.Client


def _bdecode_next(
    buf: bytes,
    idx: int,
    *,
    info_span: list[int] | None = None,
    _depth: int = 0,
) -> tuple[Any, int]:
    if _depth > _MAX_BENCODE_DEPTH:
        raise ValueError("Bencode nesting depth limit exceeded")
    if idx >= len(buf):
        raise ValueError("Unexpected end of bencoded data")
    ch = buf[idx : idx + 1]
    if ch == b"i":
        end = buf.index(b"e", idx + 1)
        return int(buf[idx + 1 : end]), end + 1
    if ch == b"l":
        idx += 1
        out: list[Any] = []
        while idx < len(buf) and buf[idx : idx + 1] != b"e":
            val, idx = _bdecode_next(buf, idx, _depth=_depth + 1)
            out.append(val)
        if idx >= len(buf):
            raise ValueError("Unterminated bencode list")
        return out, idx + 1
    if ch == b"d":
        idx += 1
        out_d: dict[bytes, Any] = {}
        while idx < len(buf) and buf[idx : idx + 1] != b"e":
            k, idx = _bdecode_next(buf, idx, _depth=_depth + 1)
            if not isinstance(k, bytes):
                raise ValueError("Bencode dictionary keys must be bytes")
            v_start = idx
            v, idx = _bdecode_next(buf, idx, _depth=_depth + 1)
            if info_span is not None and k == b"info" and not info_span:
                info_span.extend([v_start, idx])
            out_d[k] = v
        if idx >= len(buf):
            raise ValueError("Unterminated bencode dict")
        return out_d, idx + 1
    if ch.isdigit():
        colon = buf.index(b":", idx)
        length = int(buf[idx:colon])
        if length < 0:
            raise ValueError("Negative bencode string length")
        start = colon + 1
        end = start + length
        if end > len(buf):
            raise ValueError("Truncated bencode byte string")
        return buf[start:end], end
    raise ValueError(f"Invalid bencode token at {idx}: {ch!r}")


def bdecode(buf: bytes) -> Any:
    val, _ = _bdecode_next(buf, 0)
    return val


def _bencode_raw(val: Any) -> bytes:
    if isinstance(val, _RawBencode):
        return val.raw
    if isinstance(val, int):
        return f"i{val}e".encode("ascii")
    if isinstance(val, bytes):
        return f"{len(val)}:".encode("ascii") + val
    if isinstance(val, str):
        b = val.encode("utf-8")
        return f"{len(b)}:".encode("ascii") + b
    if isinstance(val, list):
        return b"l" + b"".join(_bencode_raw(x) for x in val) + b"e"
    if isinstance(val, dict):
        items = sorted(
            ((k if isinstance(k, bytes) else str(k).encode("utf-8")), v)
            for k, v in val.items()
        )
        return b"d" + b"".join(_bencode_raw(k) + _bencode_raw(v) for k, v in items) + b"e"
    raise TypeError(f"Unsupported bencode type: {type(val)}")


def _bootstrap_dht_nodes(timeout: float = 1.8) -> tuple[bytes, list[tuple[bytes, bytes, int]]]:
    """Query Mainline DHT bootstrap routers with BEP-5 find_node and return (local_id, nodes)."""
    local_id = os.urandom(20)
    target = os.urandom(20)
    pkt = _bencode_raw(
        {
            b"t": b"fn",
            b"y": b"q",
            b"q": b"find_node",
            b"a": {b"id": local_id, b"target": target},
        }
    )
    nodes: dict[bytes, tuple[bytes, bytes, int]] = {}
    sock: socket.socket | None = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.35)
        # Resolve bootstrap routers concurrently with a tight cap so offline DNS never blocks startup
        resolved_targets: list[tuple[str, int]] = []
        dns_pool = ThreadPoolExecutor(max_workers=len(DHT_BOOTSTRAP_ROUTERS))
        try:
            dns_futs = [(dns_pool.submit(socket.gethostbyname, host), port) for host, port in DHT_BOOTSTRAP_ROUTERS]
            dns_deadline = time.monotonic() + min(1.0, max(0.3, float(timeout) * 0.6))
            for fut, port in dns_futs:
                rem = max(0.01, dns_deadline - time.monotonic())
                try:
                    ip = fut.result(timeout=rem)
                    if ip:
                        resolved_targets.append((ip, port))
                except Exception:
                    continue
        finally:
            dns_pool.shutdown(wait=False, cancel_futures=True)

        for ip, port in resolved_targets:
            try:
                sock.sendto(pkt, (ip, port))
            except Exception:
                continue
        if not resolved_targets:
            return local_id, []
        deadline = time.monotonic() + max(0.2, float(timeout))
        while time.monotonic() < deadline and len(nodes) < 24:
            try:
                data, _ = sock.recvfrom(4096)
                msg = bdecode(data)
                if not isinstance(msg, dict):
                    continue
                resp = msg.get(b"r")
                raw_nodes = resp.get(b"nodes") if isinstance(resp, dict) else b""
                if not isinstance(raw_nodes, bytes):
                    continue
                for i in range(0, len(raw_nodes) - 25, 26):
                    nid = raw_nodes[i : i + 20]
                    ip_b = raw_nodes[i + 20 : i + 24]
                    pt = struct.unpack("!H", raw_nodes[i + 24 : i + 26])[0]
                    # Filter invalid 0.x.x.x and loopback 127.x.x.x peer records
                    if pt > 0 and ip_b[0] not in (0, 127) and nid not in nodes:
                        nodes[nid] = (nid, ip_b, pt)
                        if len(nodes) >= 24:
                            break
            except socket.timeout:
                if nodes:
                    break
            except Exception:
                continue
    except Exception:
        pass
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
    return local_id, list(nodes.values())


def _write_aria2_dht_dat(path: Path, local_id: bytes, nodes: list[tuple[bytes, bytes, int]]) -> None:
    """Serialize aria2c v3 IPv4 DHT routing table atomically."""
    header = (
        b"\xa1\xa2\x02\x00\x00\x00\x00\x03"
        + struct.pack("!Q", int(time.time()))
        + b"\x00" * 8
        + local_id[:20].ljust(20, b"\x00")
        + b"\x00" * 4
        + struct.pack("!I", len(nodes))
        + b"\x00" * 4
    )
    recs: list[bytes] = []
    for nid, ip_b, port in nodes:
        recs.append(
            b"\x06"
            + b"\x00" * 7
            + ip_b[:4].ljust(4, b"\x00")
            + struct.pack("!H", int(port) & 0xFFFF)
            + b"\x00" * 18
            + nid[:20].ljust(20, b"\x00")
            + b"\x00" * 4
        )
    _atomic_write_bytes(path, header + b"".join(recs))


def _ensure_aria2_dht_bootstrapped(
    dht_path: Path,
    max_age_secs: float = 43200.0,
    timeout: float = 1.8,
) -> bool:
    """Seed aria2c's routing table when missing/stale so DHT works immediately from a cold start."""
    try:
        if dht_path.exists():
            st = dht_path.stat()
            if st.st_size >= 256 and (time.time() - st.st_mtime) < max_age_secs:
                return True
    except Exception:
        pass
    local_id, nodes = _bootstrap_dht_nodes(timeout=timeout)
    if nodes:
        try:
            _write_aria2_dht_dat(dht_path, local_id, nodes)
            return True
        except Exception:
            pass
    try:
        need_fallback = (not dht_path.exists()) or (dht_path.stat().st_size < 256)
        fallback = Path.home() / ".cache" / "aria2" / "dht.dat"
        if need_fallback and fallback.exists() and fallback.stat().st_size >= 256:
            shutil.copy2(fallback, dht_path)
            return True
    except Exception:
        pass
    return False


def _walk_v2_file_tree(tree: dict[bytes, Any], prefix: list[str], out: list[dict[str, Any]]) -> int:
    """Walk a BEP 52 BitTorrent v2 `file tree` dictionary and return total byte size."""
    total = 0
    for k, v in tree.items():
        if not isinstance(v, dict):
            continue
        if k == b"" and b"length" in v:
            sz = int(v.get(b"length") or 0)
            out.append({"path": "/".join(prefix), "size": sz})
            total += sz
        else:
            seg = k.decode("utf-8", errors="replace")
            if b"" in v and isinstance(v[b""], dict) and b"length" in v[b""]:
                sz = int(v[b""].get(b"length") or 0)
                out.append({"path": "/".join([*prefix, seg]), "size": sz})
                total += sz
            else:
                total += _walk_v2_file_tree(v, [*prefix, seg], out)
    return total


def parse_torrent_bytes(raw: bytes) -> dict[str, Any]:
    """Parse a v1, hybrid, or v2 .torrent file into name, info_hash, total_size, and file entries."""
    info_span: list[int] = []
    root, _ = _bdecode_next(raw, 0, info_span=info_span)
    if not isinstance(root, dict) or b"info" not in root or not isinstance(root[b"info"], dict):
        raise ValueError("Invalid .torrent file (missing info dictionary)")
    info = root[b"info"]
    if len(info_span) == 2:
        info_bytes = raw[info_span[0] : info_span[1]]
    else:
        info_bytes = _bencode_raw(info)
    has_v2 = info.get(b"meta version") == 2 and isinstance(info.get(b"file tree"), dict)
    is_pure_v2 = has_v2 and b"pieces" not in info
    info_hash_v2 = hashlib.sha256(info_bytes).hexdigest() if has_v2 else ""
    info_hash = info_hash_v2 if is_pure_v2 else hashlib.sha1(info_bytes).hexdigest()
    raw_name = info.get(b"name.utf-8") or info.get(b"name") or b"torrent"
    name = sanitize_filename(
        raw_name.decode("utf-8", errors="replace") if isinstance(raw_name, bytes) else str(raw_name),
        "torrent",
        unquote_name=False,
    )
    files_out: list[dict[str, Any]] = []
    if b"files" in info and isinstance(info[b"files"], list):
        total_size = 0
        for f in info[b"files"]:
            if not isinstance(f, dict):
                continue
            attr = f.get(b"attr")
            if isinstance(attr, bytes) and b"p" in attr:
                continue  # Skip BEP 47 padding files
            raw_parts = f.get(b"path.utf-8") or f.get(b"path") or []
            parts = [p.decode("utf-8", errors="replace") for p in raw_parts if isinstance(p, bytes)]
            if parts and parts[0] == ".pad":
                continue
            sz = int(f.get(b"length") or 0)
            files_out.append({"path": "/".join(parts) or name, "size": sz})
            total_size += sz
    elif isinstance(info.get(b"file tree"), dict):
        total_size = _walk_v2_file_tree(info[b"file tree"], [], files_out)
    else:
        total_size = int(info.get(b"length") or 0)
        files_out.append({"path": name, "size": total_size})
    return {
        "name": name,
        "info_hash": info_hash,
        "info_hash_v2": info_hash_v2,
        "total_size": total_size,
        "files": files_out,
        "is_private": bool(info.get(b"private") in (1, b"1")),
    }


def parse_magnet_url(url: str) -> dict[str, Any]:
    """Extract display name, infohash (v1 btih or v2 btmh), and optional byte size from a magnet:? URI."""
    parsed = urlparse(url)
    qs = parse_qs(parsed.query)
    dn_raw = (qs.get("dn") or [""])[0]
    dn = sanitize_filename(dn_raw, "", unquote_name=False) if dn_raw else ""
    xt_list = qs.get("xt") or []
    info_hash = ""
    v2_hash = ""
    for xt in xt_list:
        xt_low = xt.lower()
        if "urn:btih:" in xt_low and not info_hash:
            info_hash = xt.split(":")[-1].strip()
        elif "urn:btmh:1220" in xt_low and not v2_hash:
            cand_v2 = xt.split(":")[-1].strip()
            if len(cand_v2) == 68 and cand_v2.lower().startswith("1220"):
                v2_hash = cand_v2[4:]
    if not info_hash and v2_hash:
        info_hash = v2_hash
    xl_raw = (qs.get("xl") or ["0"])[0]
    size = int(xl_raw) if xl_raw.isdigit() else 0
    trackers: list[str] = []
    seen_tr: set[str] = set()
    for raw_tr in qs.get("tr") or []:
        clean_tr = raw_tr.strip()
        if clean_tr and clean_tr not in seen_tr:
            seen_tr.add(clean_tr)
            trackers.append(clean_tr)
    return {
        "name": dn or (f"torrent-{info_hash[:10]}" if info_hash else "Magnet Download"),
        "info_hash": info_hash,
        "info_hash_v2": v2_hash,
        "size": size,
        "trackers": trackers,
    }


def _extract_root_trackers(root: dict[bytes, Any]) -> list[str]:
    orig_trackers: list[str] = []
    ann = root.get(b"announce")
    if isinstance(ann, bytes):
        t = ann.decode("utf-8", errors="ignore").strip()
        if t:
            orig_trackers.append(t)
    ann_list = root.get(b"announce-list")
    if isinstance(ann_list, list):
        for tier in ann_list:
            if isinstance(tier, list):
                for item in tier:
                    if isinstance(item, bytes):
                        t = item.decode("utf-8", errors="ignore").strip()
                        if t:
                            orig_trackers.append(t)
    return orig_trackers


def _is_torrent_private(root: dict[bytes, Any], orig_trackers: list[str]) -> bool:
    """Return True if a parsed .torrent declares private=1 (int or bytes) OR carries passkey trackers."""
    info = root.get(b"info")
    if isinstance(info, dict) and info.get(b"private") in (1, b"1"):
        return True
    return _looks_like_private_magnet(orig_trackers)


def _is_raw_torrent_private(raw: bytes, extra_trackers: list[str] | None = None) -> bool:
    """Inspect raw bencoded .torrent bytes for private=1 or private passkey tracker URLs."""
    try:
        root, _ = _bdecode_next(raw, 0)
        if not isinstance(root, dict):
            return False
        trackers = _extract_root_trackers(root)
        if extra_trackers:
            trackers.extend(extra_trackers)
        return _is_torrent_private(root, trackers)
    except Exception:
        return False


def inject_trackers_into_torrent(raw: bytes, extra_trackers: list[str] | None = None) -> bytes:
    """Merge extra + public trackers into a public .torrent dict without altering its info hash bytes."""
    info_span: list[int] = []
    root, _ = _bdecode_next(raw, 0, info_span=info_span)
    if not isinstance(root, dict) or b"info" not in root:
        return raw

    orig_trackers = _extract_root_trackers(root)
    is_private = _is_torrent_private(root, [*orig_trackers, *(extra_trackers or [])])
    if is_private and not extra_trackers:
        return raw

    # Avoid double-injection demoting explicit magnet trackers on the 2nd pass (analyze -> add_torrent_b64)
    if not is_private and not extra_trackers and DEFAULT_PUBLIC_TRACKERS[0] in orig_trackers:
        return raw

    merged: list[str] = []
    seen: set[str] = set()

    def _add(tr_str: str) -> None:
        clean = tr_str.strip()
        if clean and clean not in seen:
            seen.add(clean)
            merged.append(clean)

    # Public torrents: explicit magnet &tr= -> top 6 live DEFAULT_PUBLIC_TRACKERS -> original trackers -> remaining live trackers.
    # Private torrents: never inject public trackers; only preserve original + explicit magnet trackers.
    for t in extra_trackers or []:
        _add(t)
    if is_private:
        for t in orig_trackers:
            _add(t)
    else:
        for t in DEFAULT_PUBLIC_TRACKERS[:6]:
            _add(t)
        for t in orig_trackers:
            _add(t)
        for t in DEFAULT_PUBLIC_TRACKERS[6:]:
            _add(t)

    if merged:
        if not is_private or not root.get(b"announce"):
            root[b"announce"] = merged[0].encode("utf-8")
        root[b"announce-list"] = [[t.encode("utf-8")] for t in merged]
    if len(info_span) == 2:
        root[b"info"] = _RawBencode(raw[info_span[0] : info_span[1]])
    return _bencode_raw(root)


def _normalize_infohash_hex(info_hash: str) -> str:
    """Normalize a 40-char hex, 64-char v2 hex, or 32-char base32 BT infohash into uppercase hex."""
    clean = (info_hash or "").strip()
    if len(clean) in (40, 64) and all(c in "0123456789abcdefABCDEF" for c in clean):
        return clean.upper()
    if len(clean) == 32:
        try:
            decoded = base64.b32decode(clean.upper())
            if len(decoded) == 20:
                return decoded.hex().upper()
        except Exception:
            pass
    return ""


def _make_torrent_http_client(
    *,
    proxy_url: str | None = None,
    target_url: str = "",
    **kwargs: Any,
) -> httpx.Client:
    fn = getattr(_net_utils, "make_http_client", None)
    if callable(fn) and getattr(_net_utils, "httpx", None) is httpx:
        return fn(proxy_url=proxy_url, target_url=target_url, **kwargs)
    host = (urlparse(target_url or "").hostname or "").strip("[]").lower()
    if host in ("127.0.0.1", "::1", "localhost"):
        kwargs["proxy"] = None
        kwargs["trust_env"] = False
        return httpx.Client(**kwargs)
    clean_proxy = (proxy_url or "").strip()
    if clean_proxy:
        if clean_proxy.lower().startswith("socks5://"):
            clean_proxy = "socks5h://" + clean_proxy[len("socks5://") :]
        kwargs["proxy"] = clean_proxy
        kwargs["trust_env"] = False
    return httpx.Client(**kwargs)


def fetch_magnet_torrent_bytes(
    info_hash: str,
    timeout: float = 2.5,
    *,
    proxy_url: str | None = None,
) -> bytes | None:
    """Resolve SHA-1 verified .torrent metadata from local cache first, then fast public metadata caches."""
    hex_hash = _normalize_infohash_hex(info_hash)
    if not hex_hash:
        return None
    # 1. Instant 0ms local store hit (populated from previous downloads / P2P metadata resolutions)
    try:
        local_path = _torrents_store_dir() / f"{hex_hash.lower()}.torrent"
        if local_path.is_file():
            local_raw = _read_bounded_torrent_bytes(local_path, MAX_MAGNET_TORRENT_BYTES)
            meta = parse_torrent_bytes(local_raw)
            if str(meta.get("info_hash") or "").lower() == hex_hash.lower():
                return local_raw
    except Exception:
        pass
    if len(hex_hash) != 40:
        return None
    cache_urls = (
        f"https://itorrents.org/torrent/{hex_hash}.torrent",
    )
    headers = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"}
    # Hard wall-clock + size bounds: httpx timeouts are per-socket-operation, so a slow-drip or oversized
    # (possibly proxy-injected) response could otherwise stall LinkGrabber or exhaust memory.
    wall_deadline = time.monotonic() + max(0.5, float(timeout)) * 2.0
    try:
        with _make_torrent_http_client(
            proxy_url=proxy_url,
            target_url=cache_urls[0],
            follow_redirects=True,
            timeout=httpx.Timeout(timeout, connect=min(2.0, timeout)),
            headers=headers,
        ) as client:
            for cache_url in cache_urls:
                try:
                    if not isinstance(client, _REAL_HTTPX_CLIENT_CLS):
                        # Minimal / shimmed clients without streaming: bounded post-hoc check only
                        resp_l = client.get(cache_url)
                        raw_l = resp_l.content if resp_l.status_code == 200 else b""
                        if not raw_l or len(raw_l) > MAX_MAGNET_TORRENT_BYTES:
                            continue
                        meta_l = parse_torrent_bytes(raw_l)
                        if str(meta_l.get("info_hash") or "").lower() == hex_hash.lower():
                            return raw_l
                        continue
                    with client.stream("GET", cache_url) as resp:
                        if resp.status_code != 200:
                            continue
                        clen_raw = (resp.headers.get("content-length") or "").strip()
                        if clen_raw.isdigit() and int(clen_raw) > MAX_MAGNET_TORRENT_BYTES:
                            continue
                        buf = bytearray()
                        oversized = False
                        for piece in resp.iter_bytes():
                            buf.extend(piece)
                            if len(buf) > MAX_MAGNET_TORRENT_BYTES or time.monotonic() > wall_deadline:
                                oversized = True
                                break
                        if oversized or not buf:
                            continue
                    raw = bytes(buf)
                    meta = parse_torrent_bytes(raw)
                    if str(meta.get("info_hash") or "").lower() == hex_hash.lower():
                        return raw
                except Exception:
                    continue
    except Exception:
        return None
    return None


_PRIVATE_TRACKER_PARAM_KEYS = frozenset({
    "passkey", "authkey", "token", "key", "secret", "pid", "uid", "pk",
    "torrent_pass", "uk", "auth", "rsskey", "apikey",
})
_PRIVATE_HEX_PATH_RE = re.compile(r"/[0-9a-fA-F]{32,64}(?:/|$)")
_PRIVATE_ALNUM_PASSKEY_RE = re.compile(
    r"(?:/(?=[A-Za-z0-9_-]{24,64}/(?:announce|scrape)(?:\.[a-z0-9]+)?(?:/|$))(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Za-z])[A-Za-z0-9_-]{24,64}/"
    r"|/(?:announce|scrape)(?:\.[a-z0-9]+)?/(?=[A-Za-z0-9_-]{24,64}(?:/|$))(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Za-z])[A-Za-z0-9_-]{24,64}(?:/|$))",
    re.IGNORECASE,
)
_DAEMON_REFS: list[Any] = []
_DAEMON_REFS_LOCK = threading.Lock()


def _cleanup_all_daemons_atexit() -> None:
    with _DAEMON_REFS_LOCK:
        refs = list(_DAEMON_REFS)
        _DAEMON_REFS.clear()
    for ref in refs:
        obj = ref()
        if obj is not None:
            try:
                obj.shutdown()
            except Exception:
                pass


atexit.register(_cleanup_all_daemons_atexit)


def _register_daemon_atexit(mgr: Any) -> None:
    with _DAEMON_REFS_LOCK:
        _DAEMON_REFS[:] = [r for r in _DAEMON_REFS if r() is not None]
        _DAEMON_REFS.append(weakref.ref(mgr))


def _linux_pdeathsig_preexec() -> Any:
    """Disabled: on Linux, PR_SET_PDEATHSIG fires when the spawning *worker thread* exits,
    which would SIGTERM shared BitTorrent daemons as soon as the first download finishes.
    Calling ctypes.util.find_library inside preexec_fn also risks fork-deadlocks in multi-threaded GTK apps.
    Daemon cleanup is handled via atexit, DownloadManager.shutdown(), and aria2c --stop-with-process.
    """
    return None


def _looks_like_private_magnet(trackers: str | list[str] | tuple[str, ...]) -> bool:
    """Return True if any tracker URL (or magnet URI) carries a private passkey/authkey/token."""
    if isinstance(trackers, str):
        parsed_src = urlparse(trackers)
        tr_list = parse_qs(parsed_src.query).get("tr") or ([trackers] if parsed_src.scheme in ("http", "https", "udp") else [])
    else:
        tr_list = list(trackers or ())
    for tr in tr_list:
        try:
            p = urlparse(str(tr))
            qs = parse_qs(p.query)
            if any(k.lower() in _PRIVATE_TRACKER_PARAM_KEYS for k in qs):
                return True
            path_str = p.path or ""
            path_low = path_str.lower()
            if (
                _PRIVATE_HEX_PATH_RE.search(path_str)
                or _PRIVATE_ALNUM_PASSKEY_RE.search(path_str)
                or any(f"/{seg}/" in path_low for seg in ("passkey", "authkey", "torrent_pass", "pid", "uk"))
            ):
                return True
        except Exception:
            continue
    return False


def _enrich_magnet_trackers(magnet_url: str) -> str:
    """Append missing DEFAULT_PUBLIC_TRACKERS as &tr= query parameters onto public magnet:? URIs."""
    if not magnet_url.lower().startswith("magnet:"):
        return magnet_url
    existing_list = parse_magnet_url(magnet_url).get("trackers") or []
    if _looks_like_private_magnet(existing_list):
        return magnet_url
    existing = set(existing_list)
    extra_parts = [f"tr={quote(tr, safe='')}" for tr in DEFAULT_PUBLIC_TRACKERS if tr not in existing]
    if not extra_parts:
        return magnet_url
    sep = "&" if "?" in magnet_url else "?"
    return f"{magnet_url}{sep}{'&'.join(extra_parts)}"


def _require_magnet_infohash_hex(magnet_url: str) -> str:
    """Extract normalized 40-char uppercase hex infohash from a magnet:? URI or raise ValueError."""
    raw_hash = str(parse_magnet_url(magnet_url).get("info_hash") or "")
    hex_hash = _normalize_infohash_hex(raw_hash)
    if not hex_hash:
        raise ValueError("Magnet URI does not contain a valid btih infohash")
    return hex_hash


def _normalized_bt_status(
    gid: str,
    status: str,
    total_bytes: int = 0,
    completed_bytes: int = 0,
    upload_bytes: int = 0,
    dl_bps: int = 0,
    ul_bps: int = 0,
    connections: int = 0,
    seeders: int = 0,
    name: str = "",
    error_message: str = "",
) -> dict[str, Any]:
    """Build the unified aria2-compatible status dictionary used by DownloadManager."""
    return {
        "gid": gid,
        "status": status,
        "totalLength": str(max(0, int(total_bytes))),
        "completedLength": str(max(0, int(completed_bytes))),
        "uploadLength": str(max(0, int(upload_bytes))),
        "downloadSpeed": str(max(0, int(dl_bps))),
        "uploadSpeed": str(max(0, int(ul_bps))),
        "connections": str(max(0, int(connections))),
        "numSeeders": str(max(0, int(seeders))),
        "errorMessage": error_message,
        "followedBy": [],
        "bittorrent": {"info": {"name": name}} if name else {},
        "files": [{"path": name}] if name else [],
    }


def analyze_torrent_source(
    url_or_path: str,
    raw_bytes: bytes | None = None,
    *,
    proxy_url: str | None = None,
) -> list[GrabbedItem]:
    """Create a staged GrabbedItem for a magnet:? URI or local .torrent file."""
    missing_err = (
        "No BitTorrent engine found. Install one of: libtorrent-rasterbar (python3-libtorrent), "
        "qbittorrent-nox, transmission-daemon, rtorrent (libtorrent-rakshasa), or aria2c."
    )
    is_magnet = url_or_path.lower().startswith("magnet:")
    if is_magnet:
        meta = parse_magnet_url(url_or_path)
        norm_hash = _normalize_infohash_hex(str(meta.get("info_hash") or ""))
        if not norm_hash:
            return [
                GrabbedItem(
                    url=url_or_path,
                    resolved_url=url_or_path,
                    filename=meta.get("name") or "magnet_link",
                    package_name="BitTorrent",
                    engine="torrent",
                    category="archive",
                    selected=False,
                    status="error",
                    error="Invalid magnet link: missing a valid 40-char hex or 32-char base32 btih infohash.",
                )
            ]
        fname = meta["name"]
        sz = meta["size"]
        resolved = url_or_path
        cat = infer_category(fname) if "." in fname else "archive"
        if not _looks_like_private_magnet(meta.get("trackers") or []):
            cached_raw = fetch_magnet_torrent_bytes(
                norm_hash, **({"proxy_url": proxy_url} if proxy_url else {})
            )
            if cached_raw:
                try:
                    t_pre = parse_torrent_bytes(cached_raw)
                    magnet_trs = meta.get("trackers") or []
                    use_cached = True
                    if t_pre.get("is_private"):
                        if magnet_trs:
                            # Private torrent with explicit magnet trackers: preserve trackers without adding public ones
                            cached_raw = inject_trackers_into_torrent(cached_raw, magnet_trs)
                        else:
                            root_pre, _ = _bdecode_next(cached_raw, 0)
                            if not (isinstance(root_pre, dict) and _extract_root_trackers(root_pre)):
                                # Cached private torrent has zero trackers and magnet had none — keep magnet fallback
                                use_cached = False
                    else:
                        cached_raw = inject_trackers_into_torrent(cached_raw, magnet_trs)
                    if use_cached:
                        t_meta = parse_torrent_bytes(cached_raw)
                        if t_meta.get("name"):
                            fname = t_meta["name"]
                        if int(t_meta.get("total_size") or 0) > 0:
                            sz = int(t_meta["total_size"])
                        b64 = base64.b64encode(cached_raw).decode("ascii")
                        resolved = f"torrent-b64://{b64}"
                        cat = infer_category(fname) if len(t_meta.get("files") or []) == 1 else "archive"
                except Exception:
                    pass
    else:
        if raw_bytes is None:
            raw_bytes = _read_bounded_torrent_bytes(
                _resolve_local_torrent_path(url_or_path),
                MAX_MAGNET_TORRENT_BYTES,
            )
        elif len(raw_bytes) > MAX_MAGNET_TORRENT_BYTES:
            raise ValueError(
                f"Torrent file exceeds the {MAX_MAGNET_TORRENT_BYTES // (1024 * 1024)} MiB safety limit"
            )
        meta = parse_torrent_bytes(raw_bytes)
        fname = meta["name"]
        sz = meta["total_size"]
        b64 = base64.b64encode(raw_bytes).decode("ascii")
        resolved = f"torrent-b64://{b64}"
        cat = infer_category(fname) if len(meta["files"]) == 1 else "archive"

    if not has_torrent_engine():
        return [
            GrabbedItem(
                url=url_or_path,
                resolved_url=resolved,
                filename=fname,
                package_name="BitTorrent",
                size_bytes=sz,
                engine="torrent",
                category=cat,
                selected=False,
                status="error",
                error=missing_err,
            )
        ]

    return [
        GrabbedItem(
            url=url_or_path,
            resolved_url=resolved,
            filename=fname,
            package_name="BitTorrent",
            size_bytes=sz,
            engine="torrent",
            category=cat,
            formats=[{"id": "best", "label": "BitTorrent P2P", "ext": "torrent"}],
            selected_format="best",
            supports_range=True,
            status="ready",
        )
    ]


# ---------------- Loopback aria2c JSON-RPC Daemon ----------------

_FREE_PORT_LOCK = threading.Lock()
_RECENT_RPC_PORTS: deque[int] = deque(maxlen=24)


def _free_port() -> int:
    """Pick an unused loopback TCP port without EVER setting SO_REUSEADDR (and using SO_EXCLUSIVEADDRUSE on Windows)."""
    with _FREE_PORT_LOCK:
        held: list[socket.socket] = []
        chosen = 0
        try:
            for _ in range(8):
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                held.append(s)
                if os.name == "nt":
                    excl_opt = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
                    if excl_opt is not None:
                        try:
                            s.setsockopt(socket.SOL_SOCKET, int(excl_opt), 1)
                        except OSError:
                            pass
                s.bind(("127.0.0.1", 0))
                cand = int(s.getsockname()[1])
                if cand > 0 and cand not in _RECENT_RPC_PORTS:
                    chosen = cand
                    break
                if cand > 0:
                    chosen = cand
            if chosen > 0:
                _RECENT_RPC_PORTS.append(chosen)
            return chosen
        finally:
            for s in held:
                try:
                    s.close()
                except OSError:
                    pass


_pick_free_port = _free_port


class _RpcClientProxy:
    """Thin wrapper over a shared httpx.Client that enforces per-call timeouts."""

    __slots__ = ("_client", "_timeout")

    def __init__(self, client: httpx.Client, timeout: float) -> None:
        self._client = client
        self._timeout = float(timeout)

    @property
    def trust_env(self) -> bool:
        return bool(getattr(self._client, "trust_env", getattr(self._client, "_trust_env", False)))

    def get(self, url: str, **kwargs: Any) -> httpx.Response:
        kwargs.setdefault("timeout", self._timeout)
        return self._client.get(url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> httpx.Response:
        kwargs.setdefault("timeout", self._timeout)
        return self._client.post(url, **kwargs)


class _PooledHttpRpcMixin:
    """Thread-safe shared httpx.Client pool with per-call timeouts and close-while-in-use protection."""

    _lock: threading.RLock
    _http_client: httpx.Client | None
    _closed: bool
    _rpc_in_flight: int
    _deferred_close_clients: list[httpx.Client]

    def _init_rpc_pool(self) -> None:
        self._http_client = None
        self._closed = False
        self._rpc_in_flight = 0
        self._deferred_close_clients = []

    def _close_http_client_locked(self) -> None:
        client = self._http_client
        self._http_client = None
        if client is None:
            return
        if self._rpc_in_flight <= 0:
            try:
                client.close()
            except Exception:
                pass
        else:
            self._deferred_close_clients.append(client)

    @contextlib.contextmanager
    def _rpc_client(self, timeout: float = 6.0) -> Any:
        # Enforce trust_env=False so HTTP_PROXY / ALL_PROXY can never hijack 127.0.0.1 loopback daemon RPCs
        if not isinstance(httpx.Client, type):
            with httpx.Client(timeout=timeout, trust_env=False) as client:
                yield client
            return
        with self._lock:
            if self._closed:
                use_ephemeral = True
                client = None
            else:
                use_ephemeral = False
                if self._http_client is None or self._http_client.is_closed:
                    self._http_client = httpx.Client(timeout=6.0, trust_env=False)
                client = self._http_client
                self._rpc_in_flight += 1
        if use_ephemeral:
            with httpx.Client(timeout=timeout, trust_env=False) as ephemeral:
                yield ephemeral
            return
        assert client is not None
        try:
            yield _RpcClientProxy(client, timeout)
        finally:
            to_close: list[httpx.Client] = []
            with self._lock:
                self._rpc_in_flight = max(0, self._rpc_in_flight - 1)
                if self._rpc_in_flight == 0 and self._deferred_close_clients:
                    to_close = list(self._deferred_close_clients)
                    self._deferred_close_clients.clear()
            for old_c in to_close:
                try:
                    old_c.close()
                except Exception:
                    pass


class Aria2RpcManager(_PooledHttpRpcMixin):
    """Manages an isolated, loopback-only aria2c daemon for BitTorrent transfers."""

    engine_id = "aria2c"

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._settings_rpc_lock = threading.Lock()
        self._proc: subprocess.Popen[bytes] | None = None
        self._port = 0
        self._secret = secrets.token_hex(16)
        self._rpc_url = ""
        self._magnet_gids: set[str] = set()
        self._private_gids: set[str] = set()
        self._preexisting_meta_files: set[str] = set()
        self._init_rpc_pool()
        _register_daemon_atexit(self)

    def _cleanup_failed_start(self) -> None:
        proc = self._proc
        self._proc = None
        self._close_http_client_locked()
        _terminate_daemon_proc(proc)

    def ensure_running(
        self,
        dl_limit_kbps: int = 0,
        ul_limit_kbps: int = 0,
        seed_ratio: float = 0.0,
        seed_time_mins: int = 0,
        max_peers: int = 100,
        listen_port: int = 6881,
        enable_dht: bool = True,
        require_encryption: bool = False,
        sequential: bool = False,
    ) -> None:
        already_running = False
        with self._lock:
            if self._closed:
                raise RuntimeError("aria2c RPC daemon is shutting down")
            if self._proc is not None and self._proc.poll() is None:
                already_running = True
            else:
                aria2_bin = _find_binary("aria2c")
                if not aria2_bin:
                    raise RuntimeError(
                        "aria2c is not installed. Install aria2 with your package manager to download torrents."
                    )
                self._port = _free_port()
                self._rpc_url = f"http://127.0.0.1:{self._port}/jsonrpc"
                ul_str = f"{int(ul_limit_kbps)}K" if ul_limit_kbps > 0 else "0"
                dl_str = f"{int(dl_limit_kbps)}K" if dl_limit_kbps > 0 else "0"
                dht_str = "true" if enable_dht else "false"
                peers_n = max(10, min(500, int(max_peers)))
                lport = max(1024, min(65535, int(listen_port)))
                port_range = f"{lport}-{min(65535, lport + 10)}"
                # Default to fast portable trunc globally; per-download add_* selects falloc for save_dir's actual FS
                alloc_mode = "trunc"

                cmd = [
                    aria2_bin,
                    "--no-conf=true",
                    "--enable-rpc=true",
                    f"--rpc-listen-port={self._port}",
                    "--rpc-listen-all=false",
                    f"--rpc-secret={self._secret}",
                    "--quiet=true",
                    "--async-dns=true",
                    f"--file-allocation={alloc_mode}",
                    "--disk-cache=64M",
                    f"--enable-dht={dht_str}",
                    f"--bt-enable-lpd={dht_str}",
                    f"--enable-peer-exchange={dht_str}",
                    f"--bt-max-peers={peers_n}",
                    "--bt-max-open-files=512",
                    "--bt-detach-seed-only=true",
                    f"--listen-port={port_range}",
                    f"--dht-listen-port={port_range}",
                    "--bt-tracker-connect-timeout=4",
                    "--bt-tracker-timeout=5",
                    "--connect-timeout=4",
                    "--timeout=15",
                    "--bt-request-peer-speed-limit=50M",
                    "--max-concurrent-downloads=16",
                    "--bt-save-metadata=true",
                    "--bt-load-saved-metadata=true",
                    "--rpc-save-upload-metadata=false",
                    "--allow-overwrite=true",
                    "--auto-file-renaming=false",
                    f"--bt-require-crypto={'true' if require_encryption else 'false'}",
                    f"--bt-min-crypto-level={'arc4' if require_encryption else 'plain'}",
                    "--follow-torrent=true",
                    "--continue=true",
                    f"--max-overall-download-limit={dl_str}",
                    f"--max-overall-upload-limit={ul_str}",
                    "--seed-ratio=0.0",
                    "--bt-stop-timeout=0",
                    f"--stop-with-process={os.getpid()}",
                ]
                if enable_dht:
                    dht_path = _dht_file_path()
                    _ensure_aria2_dht_bootstrapped(dht_path)
                    cmd.append(f"--dht-entry-point={DEFAULT_DHT_ENTRY_POINT}")
                    cmd.append(f"--dht-file-path={_normalize_daemon_save_dir(dht_path)}")
                    cmd.append("--dht-message-timeout=2")
                if sequential:
                    cmd.append("--bt-prioritize-piece=head=5M,tail=2M")

                self._proc = subprocess.Popen(
                    cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    **_popen_daemon_kwargs(),
                )

                # Wait briefly for RPC endpoint to listen
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    if self._proc.poll() is not None:
                        self._cleanup_failed_start()
                        raise RuntimeError("aria2c RPC daemon exited unexpectedly")
                    try:
                        self._call("aria2.getVersion")
                        return
                    except Exception:
                        time.sleep(0.08)
                self._cleanup_failed_start()
                raise RuntimeError("Timed out waiting for aria2c RPC daemon")
        if already_running:
            self.update_global_limits(
                dl_limit_kbps,
                ul_limit_kbps,
                max_peers=max_peers,
                sequential=sequential,
                enable_dht=enable_dht,
                require_encryption=require_encryption,
                listen_port=listen_port,
            )

    def _call(self, method: str, params: list[Any] | None = None) -> Any:
        payload = {
            "jsonrpc": "2.0",
            "id": "aether",
            "method": method,
            "params": [f"token:{self._secret}", *(params or [])],
        }
        with self._rpc_client(timeout=6.0) as client:
            r = client.post(self._rpc_url, json=payload)
            r.raise_for_status()
            data = r.json()
        if "error" in data:
            raise RuntimeError(str(data["error"].get("message") or data["error"]))
        return data.get("result")

    def add_magnet(self, magnet_url: str, save_dir: str, sequential: bool = False) -> str:
        norm_save_dir = _normalize_daemon_save_dir(save_dir)
        meta = parse_magnet_url(magnet_url)
        is_priv = _looks_like_private_magnet(meta.get("trackers") or [])
        enriched = magnet_url if is_priv else _enrich_magnet_trackers(magnet_url)
        opts: dict[str, Any] = {
            "dir": norm_save_dir,
            "file-allocation": "falloc" if _supports_extent_falloc(norm_save_dir) else "trunc",
        }
        if is_priv:
            opts["bt-enable-lpd"] = "false"
            opts["enable-peer-exchange"] = "false"
            opts["bt-save-metadata"] = "false"
        else:
            opts["bt-tracker"] = ",".join(DEFAULT_PUBLIC_TRACKERS)
        if sequential:
            opts["bt-prioritize-piece"] = "head=5M,tail=2M"
        norm_ih = _normalize_infohash_hex(str(meta.get("info_hash") or "")).lower()
        pre_meta: Path | None = None
        existed_before = False
        if norm_ih and not (os.name == "nt" and "nt" not in sys.builtin_module_names and re.match(r"^[A-Za-z]:[\\/]", norm_save_dir)):
            pre_meta = _safe_host_path(norm_save_dir) / f"{norm_ih}.torrent"
            existed_before = bool(pre_meta.exists())
        gid = str(self._call("aria2.addUri", [[enriched], opts]))
        with self._lock:
            self._magnet_gids.add(gid)
            if is_priv:
                self._private_gids.add(gid)
            if existed_before and pre_meta is not None:
                self._preexisting_meta_files.add(str(pre_meta))
        return gid

    def add_torrent_b64(self, torrent_b64: str, save_dir: str, sequential: bool = False) -> str:
        norm_save_dir = _normalize_daemon_save_dir(save_dir)
        b64_payload = torrent_b64
        is_priv = False
        try:
            raw = base64.b64decode(torrent_b64)
            is_priv = _is_raw_torrent_private(raw)
            injected = inject_trackers_into_torrent(raw)
            b64_payload = base64.b64encode(injected).decode("ascii")
        except Exception:
            # Never inject public trackers onto an unparsed/unverified torrent payload
            b64_payload = torrent_b64
        opts: dict[str, Any] = {
            "dir": norm_save_dir,
            "file-allocation": "falloc" if _supports_extent_falloc(norm_save_dir) else "trunc",
            "rpc-save-upload-metadata": "false",
        }
        if is_priv:
            opts["bt-enable-lpd"] = "false"
            opts["enable-peer-exchange"] = "false"
        if sequential:
            opts["bt-prioritize-piece"] = "head=5M,tail=2M"
        return str(self._call("aria2.addTorrent", [b64_payload, [], opts]))

    def tell_status(self, gid: str) -> dict[str, Any]:
        keys = [
            "gid",
            "status",
            "totalLength",
            "completedLength",
            "uploadLength",
            "downloadSpeed",
            "uploadSpeed",
            "connections",
            "numSeeders",
            "errorMessage",
            "followedBy",
            "bittorrent",
            "files",
            "infoHash",
        ]
        st = dict(self._call("aria2.tellStatus", [gid, keys]))
        followed = st.get("followedBy") or []
        if followed:
            with self._lock:
                is_mag = gid in self._magnet_gids
                is_priv = gid in self._private_gids
                for child in followed:
                    cs = str(child or "")
                    if not cs:
                        continue
                    if is_mag:
                        self._magnet_gids.add(cs)
                    if is_priv:
                        self._private_gids.add(cs)
        files = st.get("files") or []
        first_path = str(files[0].get("path") or "") if files else ""
        if first_path.startswith("[METADATA]"):
            st["totalLength"] = "0"
            st["completedLength"] = "0"
            st["bittorrent"] = {}
            st["files"] = []
        return st

    def _collect_followed_gids(self, gid: str) -> list[str]:
        gids: list[str] = []
        queue = [gid]
        seen: set[str] = set()
        while queue:
            cur = queue.pop(0)
            if not cur or cur in seen:
                continue
            seen.add(cur)
            gids.append(cur)
            try:
                st = self._call("aria2.tellStatus", [cur, ["followedBy", "following"]])
                for child in (st or {}).get("followedBy") or []:
                    if child and str(child) not in seen:
                        queue.append(str(child))
                parent = (st or {}).get("following")
                if parent and str(parent) not in seen:
                    queue.append(str(parent))
            except Exception:
                pass
        return gids

    def pause(self, gid: str) -> None:
        for target in self._collect_followed_gids(gid):
            try:
                self._call("aria2.forcePause", [target])
            except Exception:
                pass

    def unpause(self, gid: str) -> None:
        for target in self._collect_followed_gids(gid):
            try:
                self._call("aria2.unpause", [target])
            except Exception:
                pass

    def remove(self, gid: str, delete_files: bool = False) -> None:
        paths_to_clean: list[Path] = []
        save_dirs: list[Path] = []
        meta_files: list[Path] = []
        targets = self._collect_followed_gids(gid)
        with self._lock:
            is_magnet_gid = any(t in self._magnet_gids for t in targets)
            is_priv_gid = any(t in self._private_gids for t in targets)
            for t in targets:
                self._magnet_gids.discard(t)
                self._private_gids.discard(t)
            preexisting_snap = set(self._preexisting_meta_files)
        for target in targets:
            try:
                st = self._call("aria2.tellStatus", [target, ["files", "dir", "infoHash"]])
                d_str = str((st or {}).get("dir") or "").strip()
                ih_str = str((st or {}).get("infoHash") or "").strip().lower()
                if d_str:
                    d_path = _safe_host_path(d_str)
                    save_dirs.append(d_path)
                    if is_magnet_gid and ih_str and len(ih_str) in (40, 64):
                        cand_meta = d_path / f"{ih_str}.torrent"
                        if cand_meta.is_file() and str(cand_meta) not in preexisting_snap:
                            meta_files.append(cand_meta)
                if delete_files:
                    for f in (st or {}).get("files") or []:
                        fp = str(f.get("path") or "").strip()
                        if fp and not fp.startswith("[METADATA]"):
                            paths_to_clean.append(_safe_host_path(fp))
            except Exception:
                pass
        for target in reversed(targets):
            try:
                self._call("aria2.forceRemove", [target])
            except Exception:
                pass
            try:
                self._call("aria2.removeDownloadResult", [target])
            except Exception:
                pass
        # Move aria2-generated magnet <infohash>.torrent out of Downloads (never touch pre-existing files or cache private torrents)
        for mf in meta_files:
            try:
                if not delete_files and not is_priv_gid and mf.is_file():
                    raw_meta = _read_bounded_torrent_bytes(mf, MAX_MAGNET_TORRENT_BYTES)
                    if raw_meta and not _is_raw_torrent_private(raw_meta):
                        save_torrent_bytes_to_disk(raw_meta, mf.stem, overwrite=False)
                mf.unlink(missing_ok=True)
            except OSError:
                pass
        if delete_files:
            candidate_dirs: set[Path] = set()
            roots = [d.resolve() for d in save_dirs if d.exists()]
            for p in paths_to_clean:
                try:
                    _safe_host_path(f"{p}.aria2").unlink(missing_ok=True)
                    if p.is_file():
                        p.unlink(missing_ok=True)
                    candidate_dirs.add(p.parent)
                except OSError:
                    pass
            # Clean empty multi-file torrent subdirectories strictly inside save_dir
            for cdir in sorted(candidate_dirs, key=lambda x: len(x.parts), reverse=True):
                cur = cdir
                while cur.exists():
                    try:
                        cur_res = cur.resolve()
                        if not any(cur_res != r and cur_res.is_relative_to(r) for r in roots):
                            break
                        _safe_host_path(f"{cur}.aria2").unlink(missing_ok=True)
                        cur.rmdir()
                        cur = cur.parent
                    except OSError:
                        break

    def update_global_limits(
        self,
        dl_limit_kbps: int,
        ul_limit_kbps: int,
        max_peers: int | None = None,
        sequential: bool | None = None,
        enable_dht: bool | None = None,
        require_encryption: bool | None = None,
        listen_port: int | None = None,
    ) -> None:
        with self._lock:
            if self._proc is None or self._proc.poll() is not None:
                return
        dl_str = f"{int(dl_limit_kbps)}K" if dl_limit_kbps > 0 else "0"
        ul_str = f"{int(ul_limit_kbps)}K" if ul_limit_kbps > 0 else "0"
        opts: dict[str, str] = {
            "max-overall-download-limit": dl_str,
            "max-overall-upload-limit": ul_str,
        }
        if max_peers is not None:
            opts["bt-max-peers"] = str(max(10, min(500, int(max_peers))))
        if sequential is not None:
            opts["bt-prioritize-piece"] = "head=5M,tail=2M" if sequential else ""
        if enable_dht is not None:
            dht_str = "true" if enable_dht else "false"
            opts["bt-enable-lpd"] = dht_str
            opts["enable-peer-exchange"] = dht_str
        if require_encryption is not None:
            opts["bt-require-crypto"] = "true" if require_encryption else "false"
            opts["bt-min-crypto-level"] = "arc4" if require_encryption else "plain"
        with self._settings_rpc_lock:
            try:
                self._call("aria2.changeGlobalOption", [opts])
            except Exception:
                pass
            if max_peers is not None:
                try:
                    active = self._call("aria2.tellActive", [["gid"]]) or []
                    for row in active:
                        g = str(row.get("gid") or "")
                        if g:
                            self._call("aria2.changeOption", [g, {"bt-max-peers": opts["bt-max-peers"]}])
                except Exception:
                    pass

    def shutdown(self) -> None:
        with self._lock:
            self._closed = True
            proc = self._proc
            if proc is not None:
                if proc.poll() is None and self._rpc_url:
                    try:
                        self._call("aria2.forceShutdown")
                        proc.wait(timeout=2.0)
                    except Exception:
                        pass
                _terminate_daemon_proc(proc)
                self._proc = None
            self._close_http_client_locked()


class LibtorrentSessionManager:
    """Native libtorrent-rasterbar BitTorrent session supporting uTP, UPnP/NAT-PMP, and multi-router DHT."""

    engine_id = "libtorrent"

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._ses: Any = None
        self._handles: dict[str, Any] = {}
        self._meta_times: dict[str, tuple[Any, ...]] = {}
        self._private_gids: set[str] = set()
        self._saved_meta_gids: set[str] = set()
        self._sequential_gids: set[str] = set()
        self._seq_applied_gids: set[str] = set()
        self._max_peers = 100
        self._enable_dht = True
        self._seq_counter = 0
        self._closed = False
        _register_daemon_atexit(self)

    @staticmethod
    def _require_lt() -> Any:
        lt = _import_libtorrent()
        if lt is None:
            raise RuntimeError(
                "libtorrent-rasterbar Python bindings are not installed (install python3-libtorrent or pip install libtorrent)."
            )
        return lt

    @staticmethod
    def _filter_lt_settings(lt: Any, settings: dict[str, Any]) -> dict[str, Any]:
        """Keep only keys supported by the installed libtorrent 1.2 / 2.x build."""
        try:
            if hasattr(lt, "default_settings"):
                defaults = lt.default_settings()
                if isinstance(defaults, dict) and defaults:
                    valid = set(defaults.keys())
                    return {k: v for k, v in settings.items() if k in valid}
            if hasattr(lt, "settings_pack"):
                sp_cls = lt.settings_pack
                return {k: v for k, v in settings.items() if hasattr(sp_cls, k)}
        except Exception:
            pass
        return dict(settings)

    @classmethod
    def _safe_apply_lt_settings(cls, ses: Any, lt: Any, settings: dict[str, Any]) -> None:
        """Apply libtorrent settings dict safely, falling back per-key if a build rejects any key."""
        filtered = cls._filter_lt_settings(lt, settings) if lt is not None else dict(settings)
        if not filtered or ses is None or not hasattr(ses, "apply_settings"):
            return
        try:
            ses.apply_settings(filtered)
        except Exception:
            for k, v in filtered.items():
                try:
                    ses.apply_settings({k: v})
                except Exception:
                    pass

    @classmethod
    def _safe_create_lt_session(cls, lt: Any, settings: dict[str, Any]) -> Any:
        """Instantiate libtorrent.session safely even if a setting key is unsupported on a 2.x build."""
        try:
            return lt.session(settings)
        except (KeyError, TypeError, ValueError):
            ses = lt.session()
            cls._safe_apply_lt_settings(ses, lt, settings)
            return ses

    @staticmethod
    def _apply_enc_settings(lt: Any, settings: dict[str, Any], require_encryption: bool) -> None:
        if hasattr(lt, "enc_policy"):
            pol = (
                getattr(lt.enc_policy, "pe_forced", getattr(lt.enc_policy, "forced", 0))
                if require_encryption
                else getattr(lt.enc_policy, "pe_enabled", getattr(lt.enc_policy, "enabled", 1))
            )
            settings["out_enc_policy"] = int(pol)
            settings["in_enc_policy"] = int(pol)
        if hasattr(lt, "enc_level"):
            lvl = (
                getattr(lt.enc_level, "pe_rc4", getattr(lt.enc_level, "rc4", 2))
                if require_encryption
                else getattr(lt.enc_level, "pe_both", getattr(lt.enc_level, "both", 3))
            )
            settings["allowed_enc_level"] = int(lvl)
        settings["prefer_rc4"] = bool(require_encryption)

    def ensure_running(
        self,
        dl_limit_kbps: int = 0,
        ul_limit_kbps: int = 0,
        seed_ratio: float = 0.0,
        seed_time_mins: int = 0,
        max_peers: int = 100,
        listen_port: int = 6881,
        enable_dht: bool = True,
        require_encryption: bool = False,
        sequential: bool = False,
    ) -> None:
        lt = self._require_lt()

        with self._lock:
            if self._closed:
                raise RuntimeError("libtorrent session is shutting down")
            lport = max(1024, min(65535, int(listen_port)))
            peers_n = max(10, min(500, int(max_peers)))
            self._max_peers = peers_n
            self._enable_dht = bool(enable_dht)
            dl_bps = int(dl_limit_kbps) * 1024 if dl_limit_kbps > 0 else 0
            ul_bps = int(ul_limit_kbps) * 1024 if ul_limit_kbps > 0 else 0
            cpus = os.cpu_count() or 4
            prefer_tcp_algo = int(
                getattr(getattr(lt, "bandwidth_mixed_algo_t", None), "prefer_tcp", 0)
            )
            raw_settings: dict[str, Any] = {
                "listen_interfaces": f"0.0.0.0:{lport},[::]:{lport}",
                "enable_dht": bool(enable_dht),
                "enable_lsd": bool(enable_dht),
                "enable_upnp": True,
                "enable_natpmp": True,
                "announce_to_all_tiers": True,
                "announce_to_all_trackers": True,
                "active_downloads": -1,
                "active_seeds": -1,
                "active_limit": -1,
                "dht_bootstrap_nodes": (
                    "router.bittorrent.com:6881,dht.transmissionbt.com:6881,"
                    "router.utorrent.com:6881,dht.libtorrent.org:25401,router.silotis.us:6881"
                ),
                "download_rate_limit": dl_bps,
                "upload_rate_limit": ul_bps,
                "connections_limit": max(500, peers_n * 4),
                # High-throughput session tuning (safe for both public and private trackers)
                "max_queued_disk_bytes": 32 * 1024 * 1024,
                "connection_speed": 150,
                "max_out_request_queue": 1500,
                "max_allowed_in_request_queue": 2000,
                "aio_threads": 8,
                "hashing_threads": min(4, max(2, cpus // 2)),
                "cache_size": 4096,  # lt 1.2 only (filtered out automatically on lt 2.0)
                "send_buffer_watermark": 3 * 1024 * 1024,
                "send_buffer_low_watermark": 1024 * 1024,
                "send_buffer_watermark_factor": 150,
                "unchoke_slots_limit": 24,
                "mixed_mode_algorithm": prefer_tcp_algo,  # prefer_tcp (0) so uTP delay doesn't throttle fast TCP peers
                "file_pool_size": 500,
                "checking_mem_usage": 1024,
                "peer_connect_timeout": 8,
                "request_timeout": 20,
                "rate_limit_ip_overhead": False,
                "alert_mask": 0,
            }
            self._apply_enc_settings(lt, raw_settings, bool(require_encryption))
            settings = self._filter_lt_settings(lt, raw_settings)

            if self._ses is None:
                dht_path = _lt_dht_state_path()
                ses_created = False
                if enable_dht and dht_path.exists() and hasattr(lt, "read_session_params"):
                    try:
                        raw_state = dht_path.read_bytes()
                        if raw_state:
                            sp = lt.read_session_params(raw_state)
                            if isinstance(getattr(sp, "settings", None), dict):
                                merged_s = dict(sp.settings)
                                merged_s.update(settings)
                                sp.settings = merged_s
                            else:
                                sp.settings = settings
                            self._ses = lt.session(sp)
                            ses_created = True
                    except Exception:
                        ses_created = False
                if not ses_created:
                    self._ses = self._safe_create_lt_session(lt, settings)
                    if enable_dht and dht_path.exists() and hasattr(self._ses, "load_state"):
                        try:
                            raw_state = dht_path.read_bytes()
                            if raw_state:
                                self._ses.load_state(lt.bdecode(raw_state))
                                self._safe_apply_lt_settings(self._ses, lt, settings)
                        except Exception:
                            pass
            else:
                self._safe_apply_lt_settings(self._ses, lt, settings)

    @staticmethod
    def _enable_sequential(handle: Any, lt: Any) -> None:
        if hasattr(handle, "set_flags") and hasattr(lt, "torrent_flags") and hasattr(lt.torrent_flags, "sequential_download"):
            handle.set_flags(lt.torrent_flags.sequential_download)
        elif hasattr(handle, "set_sequential_download"):
            handle.set_sequential_download(True)
        # Prioritize first & last pieces for instant media preview seeking when metadata is available
        try:
            if hasattr(handle, "torrent_file") and hasattr(handle, "piece_priority"):
                ti = handle.torrent_file()
                if ti is not None:
                    num_p = int(ti.num_pieces())
                    plen = max(16384, int(ti.piece_length()))
                    head_n = min(num_p, max(1, (4 * 1024 * 1024 + plen - 1) // plen))
                    tail_n = min(num_p, max(1, (2 * 1024 * 1024 + plen - 1) // plen))
                    for p_idx in range(head_n):
                        handle.piece_priority(p_idx, 7)
                    for p_idx in range(max(head_n, num_p - tail_n), num_p):
                        handle.piece_priority(p_idx, 7)
        except Exception:
            pass

    def _register_handle(self, handle: Any, *, is_private: bool = False, sequential: bool = False) -> str:
        # Reuse existing GID if handle is already tracked so removing one GID never destroys a duplicate's handle
        for existing_gid, existing_h in list(self._handles.items()):
            try:
                if existing_h == handle:
                    if is_private:
                        self._private_gids.add(existing_gid)
                    if sequential:
                        self._sequential_gids.add(existing_gid)
                    return existing_gid
            except Exception:
                pass
        if hasattr(handle, "set_max_connections"):
            try:
                handle.set_max_connections(self._max_peers)
            except Exception:
                pass
        self._seq_counter += 1
        gid = f"lt_{self._seq_counter}_{secrets.token_hex(4)}"
        now = time.monotonic()
        self._handles[gid] = handle
        self._meta_times[gid] = (now, 0.0)
        if is_private:
            self._private_gids.add(gid)
        if sequential:
            self._sequential_gids.add(gid)
        return gid

    def _clear_duplicate_error_flag(self, params: Any, lt: Any) -> None:
        if hasattr(lt, "torrent_flags") and hasattr(params, "flags"):
            for fname in ("paused", "duplicate_is_error", "auto_managed"):
                fl = getattr(lt.torrent_flags, fname, None)
                if fl is not None:
                    try:
                        params.flags &= ~fl
                    except Exception:
                        pass

    def add_magnet(self, magnet_url: str, save_dir: str, sequential: bool = False) -> str:
        lt = self._require_lt()
        norm_save_dir = _normalize_daemon_save_dir(save_dir)

        with self._lock:
            if self._ses is None:
                self.ensure_running()
            params = lt.parse_magnet_uri(magnet_url)
            params.save_path = norm_save_dir
            self._clear_duplicate_error_flag(params, lt)
            existing = list(getattr(params, "trackers", []) or [])
            is_priv = _looks_like_private_magnet(existing)
            if is_priv:
                if hasattr(lt, "torrent_flags") and hasattr(params, "flags"):
                    for flag_name in ("disable_dht", "disable_pex", "disable_lsd"):
                        fl = getattr(lt.torrent_flags, flag_name, None)
                        if fl is not None:
                            try:
                                params.flags |= fl
                            except Exception:
                                pass
            else:
                seen_tr = set(existing)
                merged_tr = list(existing)
                for tr in DEFAULT_PUBLIC_TRACKERS:
                    if tr not in seen_tr:
                        seen_tr.add(tr)
                        merged_tr.append(tr)
                params.trackers = merged_tr
                if hasattr(params, "tracker_tiers"):
                    params.tracker_tiers = list(range(len(merged_tr)))
            handle = self._ses.add_torrent(params)
            if hasattr(handle, "clear_error"):
                try:
                    handle.clear_error()
                except Exception:
                    pass
            if hasattr(handle, "resume"):
                try:
                    handle.resume()
                except Exception:
                    pass
            if sequential:
                self._enable_sequential(handle, lt)
            return self._register_handle(handle, is_private=is_priv, sequential=sequential)

    def add_torrent_b64(self, torrent_b64: str, save_dir: str, sequential: bool = False) -> str:
        lt = self._require_lt()
        norm_save_dir = _normalize_daemon_save_dir(save_dir)

        raw = base64.b64decode(torrent_b64)
        is_priv = _is_raw_torrent_private(raw)
        raw = inject_trackers_into_torrent(raw)
        with self._lock:
            if self._ses is None:
                self.ensure_running()
            try:
                ti = lt.torrent_info(raw)
            except Exception:
                ti = lt.torrent_info(lt.bdecode(raw))
            try:
                if hasattr(ti, "priv") and ti.priv():
                    is_priv = True
            except Exception:
                pass
            if hasattr(lt, "add_torrent_params"):
                atp = lt.add_torrent_params()
                atp.ti = ti
                atp.save_path = norm_save_dir
                self._clear_duplicate_error_flag(atp, lt)
                if is_priv and hasattr(lt, "torrent_flags") and hasattr(atp, "flags"):
                    for flag_name in ("disable_dht", "disable_pex", "disable_lsd"):
                        fl = getattr(lt.torrent_flags, flag_name, None)
                        if fl is not None:
                            try:
                                atp.flags |= fl
                            except Exception:
                                pass
                handle = self._ses.add_torrent(atp)
            else:
                handle = self._ses.add_torrent({"ti": ti, "save_path": norm_save_dir})
            if hasattr(handle, "clear_error"):
                try:
                    handle.clear_error()
                except Exception:
                    pass
            if hasattr(handle, "resume"):
                try:
                    handle.resume()
                except Exception:
                    pass
            if sequential:
                self._enable_sequential(handle, lt)
            gid = self._register_handle(handle, is_private=is_priv, sequential=sequential)
            # Already came from a .torrent payload — never overwrite or re-serialize it in tell_status
            self._saved_meta_gids.add(gid)
            if sequential:
                self._seq_applied_gids.add(gid)
            return gid

    def tell_status(self, gid: str) -> dict[str, Any]:
        with self._lock:
            handle = self._handles.get(gid)
            if handle is None or not handle.is_valid():
                return {"status": "removed"}
            lt = _import_libtorrent()
            try:
                q_flag = getattr(getattr(lt, "torrent_handle", None), "query_name", None)
                st = handle.status(q_flag) if q_flag is not None else handle.status()
            except TypeError:
                st = handle.status()
            err = str(getattr(st, "error", "") or "")
            if hasattr(st, "errc") and getattr(st.errc, "value", lambda: 0)():
                err = st.errc.message()
            if err:
                return {"status": "error", "errorMessage": err}

            total = int(getattr(st, "total_wanted", 0) or 0)
            done = int(getattr(st, "total_wanted_done", 0) or 0)
            ul_bytes = int(getattr(st, "total_payload_upload", 0) or 0)
            dl_bps = int(getattr(st, "download_rate", 0) or 0)
            ul_bps = int(getattr(st, "upload_rate", 0) or 0)
            peers = int(getattr(st, "num_peers", 0) or 0)
            seeders = int(getattr(st, "num_seeds", 0) or 0)
            if hasattr(st, "paused"):
                paused = bool(st.paused)
            elif hasattr(st, "flags") and lt is not None and hasattr(lt, "torrent_flags"):
                paused = bool(st.flags & lt.torrent_flags.paused)
            else:
                paused = False
            st_state_name = str(getattr(st, "state", "") or "").lower()
            is_checking = "checking" in st_state_name
            has_meta = bool(getattr(st, "has_metadata", False)) or (
                hasattr(handle, "has_metadata") and bool(handle.has_metadata())
            )
            is_finished = has_meta and (not is_checking) and (bool(getattr(st, "is_finished", False)) or (total > 0 and done >= total))
            if is_checking and total > 0 and done >= total:
                done = max(0, total - 1)
            bt_name = str(getattr(st, "name", "") or "") if has_meta else ""
            if has_meta:
                try:
                    ti_obj = handle.torrent_file()
                    if ti_obj is not None:
                        if not bt_name:
                            bt_name = str(ti_obj.name() or "")
                        if hasattr(ti_obj, "priv") and ti_obj.priv() is True:
                            self._private_gids.add(gid)
                        # Apply sequential piece priorities once metadata arrives (decoupled from metadata caching)
                        if gid in self._sequential_gids and gid not in self._seq_applied_gids and lt is not None:
                            self._seq_applied_gids.add(gid)
                            self._enable_sequential(handle, lt)
                        # Cache public P2P-resolved metadata to disk once so future resumes/re-adds are instant
                        if (
                            gid not in self._saved_meta_gids
                            and gid not in self._private_gids
                            and lt is not None
                            and hasattr(lt, "create_torrent")
                        ):
                            self._saved_meta_gids.add(gid)
                            try:
                                raw_gen = lt.bencode(lt.create_torrent(ti_obj).generate())
                                if isinstance(raw_gen, bytes) and raw_gen and not _is_raw_torrent_private(raw_gen):
                                    save_torrent_bytes_to_disk(raw_gen, overwrite=False)
                            except Exception:
                                pass
                except Exception:
                    pass

            is_priv_gid = gid in self._private_gids
            if not paused and not is_finished and _should_trigger_stall_reannounce(self._meta_times, gid, peers, dl_bps):
                try:
                    if hasattr(handle, "force_reannounce"):
                        handle.force_reannounce()
                    if self._enable_dht and not is_priv_gid and hasattr(handle, "force_dht_announce"):
                        handle.force_dht_announce()
                except Exception:
                    pass

            if paused and not is_finished:
                a_status = "paused"
            elif is_finished:
                a_status = "active" if not paused else "complete"
            else:
                a_status = "active"

            return _normalized_bt_status(
                gid=gid,
                status=a_status,
                total_bytes=total,
                completed_bytes=done,
                upload_bytes=ul_bytes,
                dl_bps=dl_bps,
                ul_bps=ul_bps,
                connections=peers,
                seeders=seeders,
                name=bt_name,
            )

    def pause(self, gid: str) -> None:
        with self._lock:
            handle = self._handles.get(gid)
            if handle is not None and handle.is_valid():
                lt = _import_libtorrent()
                if lt is not None:
                    try:
                        if hasattr(lt, "torrent_flags") and hasattr(handle, "unset_flags"):
                            handle.unset_flags(lt.torrent_flags.auto_managed)
                    except Exception:
                        pass
                handle.pause()

    def unpause(self, gid: str) -> None:
        with self._lock:
            handle = self._handles.get(gid)
            if handle is not None and handle.is_valid():
                if hasattr(handle, "clear_error"):
                    try:
                        handle.clear_error()
                    except Exception:
                        pass
                handle.resume()

    def remove(self, gid: str, delete_files: bool = False) -> None:
        with self._lock:
            self._meta_times.pop(gid, None)
            self._private_gids.discard(gid)
            self._saved_meta_gids.discard(gid)
            self._sequential_gids.discard(gid)
            self._seq_applied_gids.discard(gid)
            handle = self._handles.pop(gid, None)
            if handle is not None and self._ses is not None and handle.is_valid():
                try:
                    if delete_files:
                        lt = _import_libtorrent()
                        del_flag = getattr(getattr(lt, "session", None), "delete_files", None) or getattr(
                            getattr(lt, "options_t", None), "delete_files", None
                        )
                        if del_flag is not None:
                            self._ses.remove_torrent(handle, del_flag)
                            return
                    self._ses.remove_torrent(handle)
                except Exception:
                    pass

    def update_global_limits(
        self,
        dl_limit_kbps: int,
        ul_limit_kbps: int,
        max_peers: int | None = None,
        sequential: bool | None = None,
        enable_dht: bool | None = None,
        require_encryption: bool | None = None,
        listen_port: int | None = None,
    ) -> None:
        with self._lock:
            if self._ses is None:
                return
            lt = _import_libtorrent()
            patch: dict[str, Any] = {
                "download_rate_limit": int(dl_limit_kbps) * 1024 if dl_limit_kbps > 0 else 0,
                "upload_rate_limit": int(ul_limit_kbps) * 1024 if ul_limit_kbps > 0 else 0,
            }
            if max_peers is not None:
                peers_n = max(10, min(500, int(max_peers)))
                self._max_peers = peers_n
                patch["connections_limit"] = max(500, peers_n * 4)
                for h in list(self._handles.values()):
                    try:
                        if h.is_valid() and hasattr(h, "set_max_connections"):
                            h.set_max_connections(peers_n)
                    except Exception:
                        pass
            if enable_dht is not None:
                self._enable_dht = bool(enable_dht)
                patch["enable_dht"] = bool(enable_dht)
                patch["enable_lsd"] = bool(enable_dht)
            if require_encryption is not None and lt is not None:
                self._apply_enc_settings(lt, patch, bool(require_encryption))
            if listen_port is not None:
                lport = max(1024, min(65535, int(listen_port)))
                patch["listen_interfaces"] = f"0.0.0.0:{lport},[::]:{lport}"
            if sequential is not None:
                for g, h in list(self._handles.items()):
                    try:
                        if not h.is_valid():
                            continue
                        if sequential:
                            self._sequential_gids.add(g)
                            if lt is not None:
                                self._enable_sequential(h, lt)
                        else:
                            self._sequential_gids.discard(g)
                            if lt is not None and hasattr(lt, "torrent_flags") and hasattr(lt.torrent_flags, "sequential_download") and hasattr(h, "unset_flags"):
                                h.unset_flags(lt.torrent_flags.sequential_download)
                            elif hasattr(h, "set_sequential_download"):
                                h.set_sequential_download(False)
                    except Exception:
                        pass
            self._safe_apply_lt_settings(self._ses, lt, patch)

    def shutdown(self) -> None:
        with self._lock:
            self._closed = True
            if self._ses is not None and self._enable_dht:
                lt = _import_libtorrent()
                dht_path = _lt_dht_state_path()
                if (
                    lt is not None
                    and hasattr(lt, "write_session_params_buf")
                    and hasattr(lt, "save_state_flags_t")
                    and hasattr(self._ses, "session_state")
                ):
                    try:
                        buf = bytes(
                            lt.write_session_params_buf(
                                self._ses.session_state(lt.save_state_flags_t.save_dht_state)
                            )
                        )
                        if buf:
                            _atomic_write_bytes(dht_path, buf)
                    except Exception:
                        pass
                elif lt is not None and hasattr(self._ses, "save_state") and hasattr(lt, "bencode"):
                    # libtorrent 1.2 fallback
                    try:
                        flags = getattr(getattr(lt, "save_state_flags_t", None), "save_dht_state", 0x004)
                        state_dict = self._ses.save_state(flags)
                        buf = bytes(lt.bencode(state_dict))
                        if buf:
                            _atomic_write_bytes(dht_path, buf)
                    except Exception:
                        pass
            self._meta_times.clear()
            self._private_gids.clear()
            self._saved_meta_gids.clear()
            self._sequential_gids.clear()
            self._seq_applied_gids.clear()
            self._handles.clear()
            self._ses = None


class TransmissionRpcManager(_PooledHttpRpcMixin):
    """Manages an isolated, loopback-only transmission-daemon via HTTP JSON-RPC."""

    engine_id = "transmission"

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._settings_rpc_lock = threading.Lock()
        self._proc: subprocess.Popen[bytes] | None = None
        self._port = 0
        self._rpc_url = ""
        self._session_id = ""
        self._tmp_dir: str = ""
        self._meta_times: dict[str, tuple[Any, ...]] = {}
        self._enable_dht = True
        self._init_rpc_pool()
        _register_daemon_atexit(self)

    def _cleanup_failed_start(self) -> None:
        proc = self._proc
        self._proc = None
        self._close_http_client_locked()
        _terminate_daemon_proc(proc)
        if self._tmp_dir:
            _safe_rmtree(self._tmp_dir)
            self._tmp_dir = ""

    def ensure_running(
        self,
        dl_limit_kbps: int = 0,
        ul_limit_kbps: int = 0,
        seed_ratio: float = 0.0,
        seed_time_mins: int = 0,
        max_peers: int = 100,
        listen_port: int = 6881,
        enable_dht: bool = True,
        require_encryption: bool = False,
        sequential: bool = False,
    ) -> None:
        with self._lock:
            if self._closed:
                raise RuntimeError("transmission-daemon is shutting down")
            self._enable_dht = bool(enable_dht)
            lport = max(1024, min(65535, int(listen_port)))
            peers_n = max(10, min(500, int(max_peers)))
            if self._proc is None or self._proc.poll() is not None:
                tr_bin = _find_binary("transmission-daemon")
                if not tr_bin:
                    raise RuntimeError("transmission-daemon is not installed.")
                self._port = _free_port()
                self._rpc_url = f"http://127.0.0.1:{self._port}/transmission/rpc"
                self._session_id = ""
                if self._tmp_dir:
                    _safe_rmtree(self._tmp_dir)
                self._tmp_dir = tempfile.mkdtemp(prefix="aether-tr-")
                if enable_dht:
                    dht_cache = _tr_dht_cache_path()
                    if dht_cache.exists() and dht_cache.stat().st_size > 0:
                        try:
                            shutil.copy2(dht_cache, _safe_host_path(self._tmp_dir) / "dht.dat")
                        except OSError:
                            pass
                cmd = [
                    tr_bin,
                    "--foreground",
                    "--rpc-bind-address",
                    "127.0.0.1",
                    "--port",
                    str(self._port),
                    "--config-dir",
                    _normalize_daemon_save_dir(self._tmp_dir),
                    "--no-auth",
                    "--allowed",
                    "127.0.0.1",
                    "--peerport",
                    str(lport),
                    "--peerlimit-torrent",
                    str(peers_n),
                    "--dht" if enable_dht else "--no-dht",
                    "--encryption-required" if require_encryption else "--encryption-preferred",
                ]
                try:
                    self._proc = subprocess.Popen(
                        cmd,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        **_popen_daemon_kwargs(),
                    )
                except Exception:
                    _safe_rmtree(self._tmp_dir)
                    self._tmp_dir = ""
                    raise
                deadline = time.monotonic() + 6.0
                ready = False
                while time.monotonic() < deadline:
                    if self._proc.poll() is not None:
                        self._cleanup_failed_start()
                        raise RuntimeError("transmission-daemon exited unexpectedly")
                    try:
                        self._rpc_call("session-get")
                        ready = True
                        break
                    except Exception:
                        time.sleep(0.1)
                if not ready:
                    self._cleanup_failed_start()
                    raise RuntimeError("Timed out waiting for transmission-daemon RPC")

            dl_val = max(0, int(dl_limit_kbps))
            ul_val = max(0, int(ul_limit_kbps))
            try:
                self._rpc_call(
                    "session-set",
                    {
                        "speed-limit-down-enabled": dl_val > 0,
                        "speed-limit-down": dl_val,
                        "speed-limit-up-enabled": ul_val > 0,
                        "speed-limit-up": ul_val,
                        "peer-limit-global": max(500, peers_n * 4),
                        "peer-limit-per-torrent": peers_n,
                        "peer-port": lport,
                        "encryption": "required" if require_encryption else "preferred",
                        "cache-size-mb": 64,
                        "upload-slots-per-torrent": 20,
                        "dht-enabled": bool(enable_dht),
                        "pex-enabled": bool(enable_dht),
                        "lpd-enabled": bool(enable_dht),
                        "utp-enabled": True,
                        "download-queue-enabled": False,
                        "seed-queue-enabled": False,
                        "queue-stalled-enabled": False,
                        "port-forwarding-enabled": True,
                        "rename-partial-files": False,
                    },
                )
            except Exception:
                pass

    def _rpc_call(self, method: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {"method": method}
        if arguments:
            payload["arguments"] = arguments
        with self._rpc_client(timeout=6.0) as client:
            for _ in range(3):
                with self._lock:
                    sid = self._session_id
                headers = {"X-Transmission-Session-Id": sid} if sid else {}
                resp = client.post(self._rpc_url, json=payload, headers=headers)
                if resp.status_code == 409:
                    with self._lock:
                        self._session_id = str(resp.headers.get("X-Transmission-Session-Id") or "")
                    continue
                resp.raise_for_status()
                data = resp.json()
                if data.get("result") != "success":
                    raise RuntimeError(str(data.get("result") or "Transmission RPC error"))
                return dict(data.get("arguments") or {})
        raise RuntimeError("Transmission RPC session handshake failed (409)")

    def add_magnet(self, magnet_url: str, save_dir: str, sequential: bool = False) -> str:
        norm_save_dir = _normalize_daemon_save_dir(save_dir)
        enriched = _enrich_magnet_trackers(magnet_url)
        res = self._rpc_call("torrent-add", {"filename": enriched, "download-dir": norm_save_dir})
        is_dup = "torrent-added" not in res and "torrent-duplicate" in res
        t_obj = res.get("torrent-added") or res.get("torrent-duplicate") or {}
        gid = str(t_obj.get("hashString") or "")
        if not gid:
            raise RuntimeError("Transmission did not return a torrent hash for magnet link")
        if is_dup:
            self.unpause(gid)
        if sequential:
            try:
                self._rpc_call("torrent-set", {"ids": [gid], "sequential_download": True})
            except Exception:
                pass
        now = time.monotonic()
        with self._lock:
            self._meta_times[gid] = (now, 0.0)
        return gid

    def add_torrent_b64(self, torrent_b64: str, save_dir: str, sequential: bool = False) -> str:
        norm_save_dir = _normalize_daemon_save_dir(save_dir)
        raw = inject_trackers_into_torrent(base64.b64decode(torrent_b64))
        b64_payload = base64.b64encode(raw).decode("ascii")
        res = self._rpc_call("torrent-add", {"metainfo": b64_payload, "download-dir": norm_save_dir})
        is_dup = "torrent-added" not in res and "torrent-duplicate" in res
        t_obj = res.get("torrent-added") or res.get("torrent-duplicate") or {}
        gid = str(t_obj.get("hashString") or "")
        if not gid:
            raise RuntimeError("Transmission did not return a torrent hash for .torrent file")
        if is_dup:
            self.unpause(gid)
        if sequential:
            try:
                self._rpc_call("torrent-set", {"ids": [gid], "sequential_download": True})
            except Exception:
                pass
        now = time.monotonic()
        with self._lock:
            self._meta_times[gid] = (now, 0.0)
        return gid

    def tell_status(self, gid: str) -> dict[str, Any]:
        fields = [
            "id",
            "hashString",
            "name",
            "status",
            "totalSize",
            "sizeWhenDone",
            "leftUntilDone",
            "uploadedEver",
            "rateDownload",
            "rateUpload",
            "peersConnected",
            "peersSendingToUs",
            "trackerStats",
            "error",
            "errorString",
            "isFinished",
            "metadataPercentComplete",
        ]
        res = self._rpc_call("torrent-get", {"ids": [gid], "fields": fields})
        torrents = res.get("torrents") or []
        if not torrents:
            return {"status": "removed"}
        t = torrents[0]
        err_code = int(t.get("error") or 0)
        err_str = str(t.get("errorString") or "")
        if err_code >= 3:
            return {"status": "error", "errorMessage": err_str or "Transmission local torrent error"}

        total = int(t.get("sizeWhenDone") or t.get("totalSize") or 0)
        left = int(t.get("leftUntilDone") or 0)
        completed = max(0, total - left) if total > 0 else 0
        tr_status = int(t.get("status") or 0)
        is_checking = tr_status in (1, 2)  # CHECK_WAIT / CHECK
        if is_checking and total > 0 and completed >= total:
            completed = max(0, total - 1)
        is_finished = (not is_checking) and (bool(t.get("isFinished", False)) or (total > 0 and left == 0))
        meta_pct = t.get("metadataPercentComplete")
        has_meta = True if meta_pct is None else (float(meta_pct) >= 1.0)

        if tr_status == 0 and is_finished:
            a_status = "complete"
        elif tr_status == 0:
            a_status = "paused"
        else:
            a_status = "active"

        peers_conn = int(t.get("peersConnected") or 0)
        dl_bps = int(t.get("rateDownload") or 0)
        tracker_seeds = 0
        for trs in t.get("trackerStats") or []:
            if isinstance(trs, dict):
                sc = int(trs.get("seederCount") or -1)
                if sc > tracker_seeds:
                    tracker_seeds = sc
        seeders = max(tracker_seeds, int(t.get("peersSendingToUs") or 0))
        with self._lock:
            do_reann = a_status == "active" and not is_finished and _should_trigger_stall_reannounce(self._meta_times, gid, peers_conn, dl_bps)
        if do_reann:
            try:
                self._rpc_call("torrent-reannounce", {"ids": [gid]})
            except Exception:
                pass

        return _normalized_bt_status(
            gid=str(t.get("hashString") or gid),
            status=a_status,
            total_bytes=total if has_meta else 0,
            completed_bytes=completed if has_meta else 0,
            upload_bytes=int(t.get("uploadedEver") or 0),
            dl_bps=dl_bps,
            ul_bps=int(t.get("rateUpload") or 0),
            connections=peers_conn,
            seeders=seeders,
            name=str(t.get("name") or "") if has_meta else "",
        )

    def pause(self, gid: str) -> None:
        try:
            self._rpc_call("torrent-stop", {"ids": [gid]})
        except Exception:
            pass

    def unpause(self, gid: str) -> None:
        try:
            self._rpc_call("torrent-start", {"ids": [gid]})
        except Exception:
            pass

    def remove(self, gid: str, delete_files: bool = False) -> None:
        with self._lock:
            self._meta_times.pop(gid, None)
        try:
            self._rpc_call("torrent-remove", {"ids": [gid], "delete-local-data": bool(delete_files)})
        except Exception:
            pass

    def update_global_limits(
        self,
        dl_limit_kbps: int,
        ul_limit_kbps: int,
        max_peers: int | None = None,
        sequential: bool | None = None,
        enable_dht: bool | None = None,
        require_encryption: bool | None = None,
        listen_port: int | None = None,
    ) -> None:
        with self._lock:
            if self._proc is None or self._proc.poll() is not None:
                return
            if enable_dht is not None:
                self._enable_dht = bool(enable_dht)
        dl_val = max(0, int(dl_limit_kbps))
        ul_val = max(0, int(ul_limit_kbps))
        args: dict[str, Any] = {
            "speed-limit-down-enabled": dl_val > 0,
            "speed-limit-down": dl_val,
            "speed-limit-up-enabled": ul_val > 0,
            "speed-limit-up": ul_val,
        }
        if max_peers is not None:
            peers_n = max(10, min(500, int(max_peers)))
            args["peer-limit-per-torrent"] = peers_n
            args["peer-limit-global"] = max(500, peers_n * 4)
        if enable_dht is not None:
            args["dht-enabled"] = bool(enable_dht)
            args["pex-enabled"] = bool(enable_dht)
            args["lpd-enabled"] = bool(enable_dht)
        if require_encryption is not None:
            args["encryption"] = "required" if require_encryption else "preferred"
        if listen_port is not None:
            args["peer-port"] = max(1024, min(65535, int(listen_port)))
        with self._settings_rpc_lock:
            try:
                self._rpc_call("session-set", args)
            except Exception:
                pass
            if sequential is not None:
                with self._lock:
                    active_gids = list(self._meta_times.keys())
                if active_gids:
                    try:
                        self._rpc_call("torrent-set", {"ids": active_gids, "sequential_download": bool(sequential)})
                    except Exception:
                        pass

    def shutdown(self) -> None:
        with self._lock:
            self._closed = True
            self._meta_times.clear()
            proc = self._proc
            if proc is not None:
                _terminate_daemon_proc(proc, grace_timeout=2.0)
                self._proc = None
            self._close_http_client_locked()
            if self._tmp_dir:
                dht_src = _safe_host_path(self._tmp_dir) / "dht.dat"
                if self._enable_dht and dht_src.is_file():
                    try:
                        raw_dht = dht_src.read_bytes()
                        if raw_dht:
                            _atomic_write_bytes(_tr_dht_cache_path(), raw_dht)
                    except OSError:
                        pass
                _safe_rmtree(self._tmp_dir)
                self._tmp_dir = ""


class QBittorrentRpcManager(_PooledHttpRpcMixin):
    """Manages an isolated, loopback-only qbittorrent-nox daemon (libtorrent-rasterbar)."""

    engine_id = "qbittorrent"

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._settings_rpc_lock = threading.Lock()
        self._proc: subprocess.Popen[bytes] | None = None
        self._port = 0
        self._base_url = ""
        self._tmp_dir = ""
        self._meta_times: dict[str, tuple[Any, ...]] = {}
        self._hash_aliases: dict[str, str] = {}
        self._alt_hashes: dict[str, str] = {}
        self._enable_dht = True
        self._init_rpc_pool()
        _register_daemon_atexit(self)

    @staticmethod
    def _qb_hash(info_hash: str) -> str:
        """Normalize v1 (40-char) or pure v2 (64-char) hex infohash to qBittorrent's 40-char TorrentID."""
        return (info_hash or "").strip().lower()[:40]

    def _query_hashes(self, gid: str) -> str:
        """Return qBittorrent TorrentID(s) to target for a v1, v2, or hybrid torrent."""
        key = self._qb_hash(gid)
        with self._lock:
            alias = self._hash_aliases.get(key)
            if alias:
                return alias
            alt = self._alt_hashes.get(key)
        return f"{key}|{alt}" if (alt and alt != key) else key

    def _cleanup_failed_start(self) -> None:
        proc = self._proc
        self._proc = None
        self._close_http_client_locked()
        _terminate_daemon_proc(proc)
        if self._tmp_dir:
            _safe_rmtree(self._tmp_dir)
            self._tmp_dir = ""

    def ensure_running(
        self,
        dl_limit_kbps: int = 0,
        ul_limit_kbps: int = 0,
        seed_ratio: float = 0.0,
        seed_time_mins: int = 0,
        max_peers: int = 100,
        listen_port: int = 6881,
        enable_dht: bool = True,
        require_encryption: bool = False,
        sequential: bool = False,
    ) -> None:
        with self._lock:
            if self._closed:
                raise RuntimeError("qbittorrent-nox is shutting down")
            self._enable_dht = bool(enable_dht)
            lport = max(1024, min(65535, int(listen_port)))
            peers_n = max(10, min(500, int(max_peers)))
            cpus = os.cpu_count() or 4
            if self._proc is None or self._proc.poll() is not None:
                qb_bin = _find_qbittorrent_binary()
                if not qb_bin:
                    raise RuntimeError("qbittorrent-nox is not installed.")
                self._port = _free_port()
                self._base_url = f"http://127.0.0.1:{self._port}"
                if self._tmp_dir:
                    _safe_rmtree(self._tmp_dir)
                self._tmp_dir = tempfile.mkdtemp(prefix="aether-qb-")
                tmp_root = _safe_host_path(self._tmp_dir)
                cfg_dir = tmp_root / "qBittorrent" / "config"
                data_dir = tmp_root / "qBittorrent" / "data" / "BT_backup"
                cfg_dir.mkdir(parents=True, exist_ok=True)
                data_dir.mkdir(parents=True, exist_ok=True)
                if enable_dht:
                    qb_dht = _qb_dht_cache_path()
                    if qb_dht.is_file() and qb_dht.stat().st_size > 0:
                        try:
                            shutil.copy2(qb_dht, data_dir / "dht_state")
                        except OSError:
                            pass
                qb_stem = os.path.splitext(os.path.basename(qb_bin))[0].lower()
                gui_minimize_prefs = (
                    "General\\StartMinimized=true\n"
                    "General\\MinimizeToTray=true\n"
                    if qb_stem != "qbittorrent-nox"
                    else ""
                )
                cfg_text = (
                    "[LegalNotice]\n"
                    "Accepted=true\n\n"
                    "[BitTorrent]\n"
                    f"Session\\Port={lport}\n"
                    f"Session\\DHTEnabled={'true' if enable_dht else 'false'}\n"
                    f"Session\\PeXEnabled={'true' if enable_dht else 'false'}\n"
                    f"Session\\LSDEnabled={'true' if enable_dht else 'false'}\n"
                    f"Session\\Encryption={1 if require_encryption else 0}\n"
                    f"Session\\MaxConnectionsPerTorrent={peers_n}\n"
                    f"Session\\MaxConnections={max(500, peers_n * 4)}\n"
                    f"Session\\GlobalDLSpeedLimit={max(0, int(dl_limit_kbps))}\n"
                    f"Session\\GlobalUPSpeedLimit={max(0, int(ul_limit_kbps))}\n"
                    "Session\\BTProtocol=Both\n"
                    "Session\\QueueingSystemEnabled=false\n"
                    "Session\\AnnounceToAllTiers=true\n"
                    "Session\\AnnounceToAllTrackers=true\n"
                    "Session\\DisableAutoTMMByDefault=true\n\n"
                    "[Preferences]\n"
                    f"{gui_minimize_prefs}"
                    "Connection\\UPnP=true\n"
                    "WebUI\\Enabled=true\n"
                    "WebUI\\Address=127.0.0.1\n"
                    f"WebUI\\Port={self._port}\n"
                    "WebUI\\LocalHostAuth=false\n"
                    "WebUI\\AuthSubnetWhitelistEnabled=true\n"
                    "WebUI\\AuthSubnetWhitelist=127.0.0.1/32\n"
                    "WebUI\\CSRFProtection=false\n"
                )
                (cfg_dir / "qBittorrent.conf").write_text(cfg_text, encoding="utf-8")
                (cfg_dir / "qBittorrent.ini").write_text(cfg_text, encoding="utf-8")

                try:
                    qb_cmd = [
                        qb_bin,
                        f"--profile={_normalize_daemon_save_dir(self._tmp_dir)}",
                        f"--webui-port={self._port}",
                    ]
                    if qb_stem == "qbittorrent-nox":
                        qb_cmd.append("--confirm-legal-notice")
                    else:
                        qb_cmd.append("--no-splash")
                    self._proc = subprocess.Popen(
                        qb_cmd,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        **_popen_daemon_kwargs(),
                    )
                except Exception:
                    _safe_rmtree(self._tmp_dir)
                    self._tmp_dir = ""
                    raise
                deadline = time.monotonic() + 6.0
                ready = False
                with self._rpc_client(timeout=2.0) as client:
                    while time.monotonic() < deadline:
                        if self._proc.poll() is not None:
                            self._cleanup_failed_start()
                            raise RuntimeError("qbittorrent-nox exited unexpectedly")
                        try:
                            r = client.get(f"{self._base_url}/api/v2/app/version")
                            if r.status_code == 200:
                                ready = True
                                break
                        except Exception:
                            pass
                        time.sleep(0.12)
                if not ready:
                    self._cleanup_failed_start()
                    raise RuntimeError("Timed out waiting for qbittorrent-nox WebUI")

                try:
                    startup_prefs = {
                        "queueing_enabled": False,
                        "max_active_downloads": -1,
                        "max_active_uploads": -1,
                        "max_active_torrents": -1,
                        "announce_to_all_tiers": True,
                        "announce_to_all_trackers": True,
                        "max_connec": max(500, peers_n * 4),
                        "max_connec_per_torrent": peers_n,
                        "max_uploads": max(60, peers_n),
                        "max_uploads_per_torrent": max(20, peers_n // 2),
                        "connection_speed": 150,
                        "async_io_threads": min(16, max(8, cpus)),
                        "hashing_threads": min(4, max(2, cpus // 2)),
                        "send_buffer_watermark": 3072,
                        "send_buffer_low_watermark": 512,
                        "send_buffer_watermark_factor": 150,
                        "file_pool_size": 500,
                        "bittorrent_protocol": 0,
                        "utp_tcp_mixed_mode": 0,
                        "limit_tcp_overhead": False,
                        "save_resume_data_interval": 0,
                        "dht": bool(enable_dht),
                        "pex": bool(enable_dht),
                        "lsd": bool(enable_dht),
                        "encryption": 1 if require_encryption else 0,
                        "listen_port": lport,
                        "upnp": True,
                    }
                    with self._rpc_client(timeout=4.0) as client:
                        client.post(
                            f"{self._base_url}/api/v2/app/setPreferences",
                            data={"json": json.dumps(startup_prefs)},
                        )
                except Exception:
                    pass

        self.update_global_limits(
            dl_limit_kbps,
            ul_limit_kbps,
            max_peers=max_peers,
            sequential=sequential,
            enable_dht=enable_dht,
            require_encryption=require_encryption,
            listen_port=listen_port,
        )

    def add_magnet(self, magnet_url: str, save_dir: str, sequential: bool = False) -> str:
        norm_save_dir = _normalize_daemon_save_dir(save_dir)
        meta = parse_magnet_url(magnet_url)
        info_hash = self._qb_hash(_require_magnet_infohash_hex(magnet_url))
        v2_hex = _normalize_infohash_hex(str(meta.get("info_hash_v2") or ""))
        v2_trunc = self._qb_hash(v2_hex) if v2_hex else ""
        enriched = _enrich_magnet_trackers(magnet_url)
        data = {
            "urls": enriched,
            "savepath": norm_save_dir,
            "sequentialDownload": "true" if sequential else "false",
            "firstLastPiecePrio": "true" if sequential else "false",
        }
        with self._rpc_client(timeout=8.0) as client:
            r = client.post(f"{self._base_url}/api/v2/torrents/add", data=data)
            r.raise_for_status()
            if (r.text or "").strip().lower().startswith("fail"):
                raise RuntimeError(f"qBittorrent rejected magnet link: {r.text.strip()}")
        now = time.monotonic()
        with self._lock:
            self._meta_times[info_hash] = (now, 0.0)
            self._hash_aliases.pop(info_hash, None)
            if v2_trunc and v2_trunc != info_hash:
                self._alt_hashes[info_hash] = v2_trunc
            else:
                self._alt_hashes.pop(info_hash, None)
        self.unpause(info_hash)
        return info_hash

    def add_torrent_b64(self, torrent_b64: str, save_dir: str, sequential: bool = False) -> str:
        norm_save_dir = _normalize_daemon_save_dir(save_dir)
        raw = inject_trackers_into_torrent(base64.b64decode(torrent_b64))
        parsed = parse_torrent_bytes(raw)
        info_hash = self._qb_hash(str(parsed["info_hash"]))
        v2_trunc = self._qb_hash(str(parsed.get("info_hash_v2") or ""))
        data = {
            "savepath": norm_save_dir,
            "sequentialDownload": "true" if sequential else "false",
            "firstLastPiecePrio": "true" if sequential else "false",
        }
        files = {"torrents": ("download.torrent", raw, "application/x-bittorrent")}
        with self._rpc_client(timeout=8.0) as client:
            r = client.post(f"{self._base_url}/api/v2/torrents/add", data=data, files=files)
            r.raise_for_status()
            if (r.text or "").strip().lower().startswith("fail"):
                raise RuntimeError(f"qBittorrent rejected .torrent file: {r.text.strip()}")
        now = time.monotonic()
        with self._lock:
            self._meta_times[info_hash] = (now, 0.0)
            self._hash_aliases.pop(info_hash, None)
            if v2_trunc and v2_trunc != info_hash:
                self._alt_hashes[info_hash] = v2_trunc
            else:
                self._alt_hashes.pop(info_hash, None)
        self.unpause(info_hash)
        return info_hash

    def tell_status(self, gid: str) -> dict[str, Any]:
        key = self._qb_hash(gid)
        query_h = self._query_hashes(key)
        with self._lock:
            alt = self._alt_hashes.get(key, "")
        with self._rpc_client(timeout=6.0) as client:
            r = client.get(f"{self._base_url}/api/v2/torrents/info", params={"hashes": query_h})
            r.raise_for_status()
            rows = r.json()
            if not rows:
                # Fallback scan catches hybrid torrents re-keyed by libtorrent 2.0 from v1 to truncated v2
                r_all = client.get(f"{self._base_url}/api/v2/torrents/info")
                r_all.raise_for_status()
                cands = {c for c in (key, alt) if c}
                for row in r_all.json() or []:
                    r_h = str(row.get("hash") or "").lower()
                    r_v1 = str(row.get("infohash_v1") or "").lower()
                    r_v2 = str(row.get("infohash_v2") or "").lower()[:40]
                    if any(x in cands for x in (r_h, r_v1, r_v2) if x):
                        rows = [row]
                        break
        if not rows:
            with self._lock:
                meta = self._meta_times.get(key)
            if meta is not None and (time.monotonic() - meta[0]) < 4.0:
                return _normalized_bt_status(
                    gid=key,
                    status="active",
                    total_bytes=0,
                    completed_bytes=0,
                    upload_bytes=0,
                    dl_bps=0,
                    ul_bps=0,
                    connections=0,
                    seeders=0,
                    name="",
                )
            return {"status": "removed"}
        t = rows[0]
        actual_hash = str(t.get("hash") or key).lower()
        if actual_hash:
            with self._lock:
                self._hash_aliases[key] = actual_hash
        qstate = str(t.get("state") or "")
        total = max(0, int(t.get("total_size") or t.get("size") or 0))
        completed = max(0, int(t.get("completed") or 0))
        if qstate in ("error", "missingFiles"):
            return {"status": "error", "errorMessage": f"qBittorrent state: {qstate}"}
        if qstate in ("pausedUP", "stoppedUP"):
            a_status = "complete"
            if total > 0:
                completed = total
        elif qstate in ("pausedDL", "stoppedDL"):
            a_status = "paused"
        else:
            a_status = "active"
            if qstate in ("uploading", "stalledUP", "forcedUP", "queuedUP") and total > 0:
                completed = total
            elif qstate in ("checkingDL", "checkingUP", "checkingResumeData") and total > 0 and completed >= total:
                completed = max(0, total - 1)

        peers_conn = int(t.get("num_leechs") or 0) + int(t.get("num_seeds") or 0)
        dl_bps = int(t.get("dlspeed") or 0)
        is_finished = total > 0 and completed >= total
        with self._lock:
            do_reann = a_status == "active" and not is_finished and _should_trigger_stall_reannounce(self._meta_times, key, peers_conn, dl_bps)
        if do_reann:
            try:
                with self._rpc_client(timeout=4.0) as client:
                    client.post(f"{self._base_url}/api/v2/torrents/reannounce", data={"hashes": actual_hash or key})
            except Exception:
                pass

        return _normalized_bt_status(
            gid=actual_hash or key,
            status=a_status,
            total_bytes=total,
            completed_bytes=completed,
            upload_bytes=int(t.get("uploaded") or 0),
            dl_bps=dl_bps,
            ul_bps=int(t.get("upspeed") or 0),
            connections=peers_conn,
            seeders=int(t.get("num_seeds") or 0),
            name="" if qstate in ("metaDL", "forcedMetaDL") else str(t.get("name") or ""),
        )

    def _post_action_with_legacy(self, v5_ep: str, v4_ep: str, gid: str) -> None:
        hashes = self._query_hashes(gid)
        with self._rpc_client(timeout=5.0) as client:
            r = client.post(f"{self._base_url}/api/v2/torrents/{v5_ep}", data={"hashes": hashes})
            if r.status_code == 404:
                client.post(f"{self._base_url}/api/v2/torrents/{v4_ep}", data={"hashes": hashes})

    def pause(self, gid: str) -> None:
        try:
            self._post_action_with_legacy("stop", "pause", gid)
        except Exception:
            pass

    def unpause(self, gid: str) -> None:
        try:
            self._post_action_with_legacy("start", "resume", gid)
        except Exception:
            pass

    def remove(self, gid: str, delete_files: bool = False) -> None:
        key = self._qb_hash(gid)
        hashes = self._query_hashes(key)
        with self._lock:
            self._meta_times.pop(key, None)
            self._hash_aliases.pop(key, None)
            self._alt_hashes.pop(key, None)
        try:
            with self._rpc_client(timeout=5.0) as client:
                client.post(
                    f"{self._base_url}/api/v2/torrents/delete",
                    data={"hashes": hashes, "deleteFiles": "true" if delete_files else "false"},
                )
        except Exception:
            pass

    def update_global_limits(
        self,
        dl_limit_kbps: int,
        ul_limit_kbps: int,
        max_peers: int | None = None,
        sequential: bool | None = None,
        enable_dht: bool | None = None,
        require_encryption: bool | None = None,
        listen_port: int | None = None,
    ) -> None:
        with self._lock:
            if self._proc is None or self._proc.poll() is not None:
                return
            if enable_dht is not None:
                self._enable_dht = bool(enable_dht)
        prefs: dict[str, Any] = {
            "dl_limit": int(dl_limit_kbps) * 1024 if dl_limit_kbps > 0 else 0,
            "up_limit": int(ul_limit_kbps) * 1024 if ul_limit_kbps > 0 else 0,
        }
        if max_peers is not None:
            peers_n = max(10, min(500, int(max_peers)))
            prefs["max_connec_per_torrent"] = peers_n
            prefs["max_connec"] = max(500, peers_n * 4)
            prefs["max_uploads"] = max(60, peers_n)
            prefs["max_uploads_per_torrent"] = max(20, peers_n // 2)
        if enable_dht is not None:
            prefs["dht"] = bool(enable_dht)
            prefs["pex"] = bool(enable_dht)
            prefs["lsd"] = bool(enable_dht)
        if require_encryption is not None:
            prefs["encryption"] = 1 if require_encryption else 0
        if listen_port is not None:
            prefs["listen_port"] = max(1024, min(65535, int(listen_port)))
        with self._settings_rpc_lock:
            try:
                with self._rpc_client(timeout=5.0) as client:
                    client.post(
                        f"{self._base_url}/api/v2/app/setPreferences",
                        data={"json": json.dumps(prefs)},
                    )
                    if sequential is not None:
                        r_info = client.get(f"{self._base_url}/api/v2/torrents/info")
                        if r_info.status_code == 200:
                            rows = r_info.json() or []
                            seq_toggle = [
                                str(row.get("hash") or "").lower()
                                for row in rows
                                if bool(row.get("seq_dl")) != bool(sequential) and row.get("hash")
                            ]
                            fl_toggle = [
                                str(row.get("hash") or "").lower()
                                for row in rows
                                if bool(row.get("f_l_piece_prio")) != bool(sequential) and row.get("hash")
                            ]
                            if seq_toggle:
                                client.post(
                                    f"{self._base_url}/api/v2/torrents/toggleSequentialDownload",
                                    data={"hashes": "|".join(seq_toggle)},
                                )
                            if fl_toggle:
                                client.post(
                                    f"{self._base_url}/api/v2/torrents/toggleFirstLastPiecePrio",
                                    data={"hashes": "|".join(fl_toggle)},
                                )
            except Exception:
                pass

    def shutdown(self) -> None:
        with self._lock:
            self._closed = True
            self._meta_times.clear()
            self._hash_aliases.clear()
            self._alt_hashes.clear()
            proc = self._proc
            if proc is not None:
                if proc.poll() is None and self._base_url:
                    try:
                        with self._rpc_client(timeout=2.0) as client:
                            client.post(f"{self._base_url}/api/v2/app/shutdown")
                        proc.wait(timeout=2.0)
                    except Exception:
                        pass
                _terminate_daemon_proc(proc)
                self._proc = None
            self._close_http_client_locked()
            if self._tmp_dir:
                if self._enable_dht:
                    for rel_parts in (
                        ("qBittorrent", "data", "BT_backup", "dht_state"),
                        ("qBittorrent", "config", "dht_state"),
                    ):
                        cand = _safe_host_path(self._tmp_dir, *rel_parts)
                        if cand.is_file():
                            try:
                                raw_dht = cand.read_bytes()
                                if raw_dht:
                                    _atomic_write_bytes(_qb_dht_cache_path(), raw_dht)
                                    break
                            except OSError:
                                pass
                _safe_rmtree(self._tmp_dir)
                self._tmp_dir = ""


class RtorrentSessionManager:
    """Manages an isolated rTorrent process (libtorrent-rakshasa) via local Unix SCGI XML-RPC."""

    engine_id = "rtorrent"

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._settings_rpc_lock = threading.Lock()
        self._proc: subprocess.Popen[bytes] | None = None
        self._pty_master: int | None = None
        self._pty_stop_ev: threading.Event | None = None
        self._pty_thread: threading.Thread | None = None
        self._tmp_dir = ""
        self._sock_path = ""
        self._meta_times: dict[str, tuple[Any, ...]] = {}
        self._last_is_meta: dict[str, float] = {}
        self._save_dirs: dict[str, str] = {}
        self._enable_dht = True
        self._dht_bootstrapped = False
        self._closed = False
        _register_daemon_atexit(self)

    def _stop_pty_drain_locked(self) -> None:
        """Signal any active PTY drain thread to exit and close its master FD (single-owner FD lifetime)."""
        stop_ev = self._pty_stop_ev
        t = self._pty_thread
        fd = self._pty_master
        self._pty_stop_ev = None
        self._pty_thread = None
        self._pty_master = None
        if stop_ev is not None:
            stop_ev.set()
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=1.0)
        elif t is None and fd is not None:
            # Drain thread was never started (e.g. Popen failed before spawn) — close FD directly
            try:
                os.close(fd)
            except OSError:
                pass

    def _cleanup_failed_start(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is not None:
            if proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=1.5)
                except Exception:
                    pass
            if proc.poll() is None:
                try:
                    proc.kill()
                    proc.wait(timeout=1.0)
                except Exception:
                    pass
        self._stop_pty_drain_locked()
        if self._tmp_dir:
            _safe_rmtree(self._tmp_dir)
            self._tmp_dir = ""
        self._sock_path = ""

    @staticmethod
    def _encode_scgi_xmlrpc(method: str, params: tuple[Any, ...]) -> bytes:
        body = xmlrpc.client.dumps(params, methodname=method, encoding="utf-8", allow_none=False).encode("utf-8")
        scgi_headers = (
            f"CONTENT_LENGTH\x00{len(body)}\x00SCGI\x001\x00REQUEST_METHOD\x00POST\x00REQUEST_URI\x00/RPC2\x00"
        ).encode("ascii")
        return f"{len(scgi_headers)}:".encode("ascii") + scgi_headers + b"," + body

    _ILLEGAL_XML_CTRL_RE = re.compile(rb"[\x00-\x08\x0b\x0c\x0e-\x1f]")

    @classmethod
    def _parse_scgi_response(cls, raw: bytes) -> Any:
        if b"\r\n\r\n" in raw:
            _, xml_body = raw.split(b"\r\n\r\n", 1)
        elif b"\n\n" in raw:
            _, xml_body = raw.split(b"\n\n", 1)
        else:
            xml_body = raw
        xml_clean = cls._ILLEGAL_XML_CTRL_RE.sub(b"", xml_body)
        results, _ = xmlrpc.client.loads(xml_clean)
        return results[0] if len(results) == 1 else results

    def _scgi_call(self, method: str, *params: Any) -> Any:
        af_unix = getattr(socket, "AF_UNIX", None)
        if af_unix is None:
            raise RuntimeError("rTorrent Unix SCGI sockets are not supported on Windows")
        packet = self._encode_scgi_xmlrpc(method, params)
        with socket.socket(af_unix, socket.SOCK_STREAM) as sock:
            sock.settimeout(6.0)
            sock.connect(self._sock_path)
            sock.sendall(packet)
            chunks: list[bytes] = []
            while True:
                buf = sock.recv(65536)
                if not buf:
                    break
                chunks.append(buf)
        return self._parse_scgi_response(b"".join(chunks))

    def ensure_running(
        self,
        dl_limit_kbps: int = 0,
        ul_limit_kbps: int = 0,
        seed_ratio: float = 0.0,
        seed_time_mins: int = 0,
        max_peers: int = 100,
        listen_port: int = 6881,
        enable_dht: bool = True,
        require_encryption: bool = False,
        sequential: bool = False,
    ) -> None:
        with self._lock:
            if self._closed:
                raise RuntimeError("rtorrent is shutting down")
            if os.name == "nt" or pty is None:
                raise RuntimeError(
                    "rTorrent is not supported on Windows (use libtorrent, qBittorrent, Transmission, or aria2c)."
                )
            self._enable_dht = bool(enable_dht)
            if self._proc is None or self._proc.poll() is not None:
                rt_bin = _find_binary("rtorrent")
                if not rt_bin:
                    raise RuntimeError("rtorrent (libtorrent-rakshasa) is not installed.")
                if self._tmp_dir:
                    _safe_rmtree(self._tmp_dir)
                self._tmp_dir = tempfile.mkdtemp(prefix="aether-rt-")
                sess_dir = Path(self._tmp_dir) / "session"
                dl_dir = Path(self._tmp_dir) / "dl"
                sess_dir.mkdir(parents=True, exist_ok=True)
                dl_dir.mkdir(parents=True, exist_ok=True)
                if enable_dht:
                    rt_dht = _rt_dht_cache_path()
                    if rt_dht.is_file() and rt_dht.stat().st_size > 0:
                        try:
                            shutil.copy2(rt_dht, sess_dir / "rtorrent.dht_cache")
                        except OSError:
                            pass
                self._sock_path = str(Path(self._tmp_dir) / "rpc.sock")
                rc_path = Path(self._tmp_dir) / "rtorrent.rc"

                lport = max(1024, min(65535, int(listen_port)))
                peers_n = max(10, min(500, int(max_peers)))
                min_peers_n = min(peers_n, max(20, peers_n // 2))
                dl_kb = max(0, int(dl_limit_kbps))
                ul_kb = max(0, int(ul_limit_kbps))
                enc_line = (
                    "require,require_RC4,allow_incoming,try_outgoing"
                    if require_encryption
                    else "allow_incoming,try_outgoing,enable_retry"
                )
                dht_bootstrap_rc = ""
                if enable_dht:
                    dht_bootstrap_rc = (
                        'schedule2 = aether_dht_1, 1, 0, "dht.add_node=router.bittorrent.com:6881"\n'
                        'schedule2 = aether_dht_2, 2, 0, "dht.add_node=dht.transmissionbt.com:6881"\n'
                        'schedule2 = aether_dht_3, 3, 0, "dht.add_node=router.utorrent.com:6881"\n'
                        'schedule2 = aether_dht_4, 4, 0, "dht.add_node=dht.libtorrent.org:25401"\n'
                    )
                self._dht_bootstrapped = bool(enable_dht)
                soft_nofile = 1024
                if resource is not None and hasattr(resource, "RLIMIT_NOFILE"):
                    try:
                        soft_nofile = int(resource.getrlimit(resource.RLIMIT_NOFILE)[0])
                    except Exception:
                        soft_nofile = 1024
                if soft_nofile <= 0:
                    soft_nofile = 1024
                fd_limit_rc = ""
                if soft_nofile >= 1024:
                    max_open_sockets = min(2048, soft_nofile // 2)
                    max_open_files = min(1024, max(128, soft_nofile // 3))
                    fd_limit_rc = (
                        f"network.max_open_sockets.set = {max_open_sockets}\n"
                        f"network.max_open_files.set = {max_open_files}\n"
                    )
                rc_text = (
                    f"network.scgi.open_local = {self._sock_path}\n"
                    "network.xmlrpc.size_limit.set = 16M\n"
                    f"session.path.set = {sess_dir}\n"
                    f"directory.default.set = {dl_dir}\n"
                    f"network.port_range.set = {lport}-{min(65535, lport + 10)}\n"
                    "network.port_random.set = no\n"
                    f"{fd_limit_rc}"
                    "pieces.memory.max.set = 2048M\n"
                    "network.receive_buffer.size.set = 4M\n"
                    "network.send_buffer.size.set = 4M\n"
                    f"dht.port.set = {lport}\n"
                    f"dht.mode.set = {'on' if enable_dht else 'off'}\n"
                    f"protocol.pex.set = {'yes' if enable_dht else 'no'}\n"
                    f"protocol.encryption.set = {enc_line}\n"
                    "trackers.use_udp.set = yes\n"
                    "trackers.numwant.set = 100\n"
                    "throttle.max_downloads.global.set = 0\n"
                    "throttle.max_uploads.global.set = 0\n"
                    f"throttle.max_downloads.set = {max(50, peers_n)}\n"
                    f"throttle.max_uploads.set = {max(25, peers_n // 2)}\n"
                    f"throttle.min_peers.normal.set = {min_peers_n}\n"
                    f"throttle.max_peers.normal.set = {peers_n}\n"
                    f"throttle.min_peers.seed.set = {min(peers_n, 20)}\n"
                    f"throttle.max_peers.seed.set = {peers_n}\n"
                    f"throttle.global_down.max_rate.set_kb = {dl_kb}\n"
                    f"throttle.global_up.max_rate.set_kb = {ul_kb}\n"
                    "system.umask.set = 0022\n"
                    f"{dht_bootstrap_rc}"
                )
                rc_path.write_text(rc_text, encoding="utf-8")

                self._stop_pty_drain_locked()

                master_fd, slave_fd = pty.openpty()
                self._pty_master = master_fd
                try:
                    self._proc = subprocess.Popen(
                        [rt_bin, "-n", "-D", "-o", f"import={rc_path}"],
                        stdin=slave_fd,
                        stdout=slave_fd,
                        stderr=slave_fd,
                        start_new_session=True,
                    )
                except Exception:
                    self._stop_pty_drain_locked()
                    _safe_rmtree(self._tmp_dir)
                    self._tmp_dir = ""
                    raise
                finally:
                    os.close(slave_fd)

                pty_stop_ev = threading.Event()
                self._pty_stop_ev = pty_stop_ev

                def _drain_pty(fd: int, stop_ev: threading.Event) -> None:
                    poller = select.poll() if hasattr(select, "poll") else None
                    if poller is not None:
                        poller.register(fd, select.POLLIN)
                    try:
                        while not stop_ev.is_set():
                            try:
                                if poller is not None:
                                    events = poller.poll(200)
                                else:
                                    events, _, _ = select.select([fd], [], [], 0.2)
                            except (OSError, ValueError):
                                break
                            if not events:
                                continue
                            try:
                                chunk = os.read(fd, 4096)
                                if not chunk:
                                    break
                            except OSError:
                                break
                    finally:
                        try:
                            os.close(fd)
                        except OSError:
                            pass

                pty_t = threading.Thread(
                    target=_drain_pty,
                    args=(master_fd, pty_stop_ev),
                    name="aether-rt-pty",
                    daemon=True,
                )
                self._pty_thread = pty_t
                pty_t.start()

                deadline = time.monotonic() + 6.0
                ready = False
                while time.monotonic() < deadline:
                    if self._proc.poll() is not None:
                        self._cleanup_failed_start()
                        raise RuntimeError("rtorrent process exited unexpectedly")
                    if os.path.exists(self._sock_path):
                        try:
                            self._scgi_call("system.client_version")
                            ready = True
                            break
                        except Exception:
                            pass
                    time.sleep(0.1)
                if not ready:
                    self._cleanup_failed_start()
                    raise RuntimeError("Timed out waiting for rTorrent SCGI XML-RPC socket")

        self.update_global_limits(
            dl_limit_kbps,
            ul_limit_kbps,
            max_peers=max_peers,
            sequential=sequential,
            enable_dht=enable_dht,
            require_encryption=require_encryption,
            listen_port=listen_port,
        )

    def add_magnet(self, magnet_url: str, save_dir: str, sequential: bool = False) -> str:
        info_hash = _require_magnet_infohash_hex(magnet_url).upper()
        if len(info_hash) != 40:
            raise RuntimeError(
                "rTorrent does not support pure BitTorrent v2 torrents/magnets (use libtorrent or qBittorrent)."
            )
        enriched = _enrich_magnet_trackers(magnet_url)
        safe_dir = save_dir.replace("\\", "\\\\").replace('"', '\\"')
        self._scgi_call("load.start", "", enriched, f'd.directory.set="{safe_dir}"')
        try:
            self._scgi_call("d.start", info_hash)
        except Exception:
            pass
        now = time.monotonic()
        with self._lock:
            self._meta_times[info_hash] = (now, 0.0)
            self._save_dirs[info_hash] = str(save_dir)
        return info_hash

    def add_torrent_b64(self, torrent_b64: str, save_dir: str, sequential: bool = False) -> str:
        raw = inject_trackers_into_torrent(base64.b64decode(torrent_b64))
        info_hash = str(parse_torrent_bytes(raw)["info_hash"]).upper()
        if len(info_hash) != 40:
            raise RuntimeError(
                "rTorrent does not support pure BitTorrent v2 torrents/magnets (use libtorrent or qBittorrent)."
            )
        safe_dir = save_dir.replace("\\", "\\\\").replace('"', '\\"')
        self._scgi_call("load.raw_start", "", xmlrpc.client.Binary(raw), f'd.directory.set="{safe_dir}"')
        try:
            self._scgi_call("d.start", info_hash)
        except Exception:
            pass
        now = time.monotonic()
        with self._lock:
            self._meta_times[info_hash] = (now, 0.0)
            self._save_dirs[info_hash] = str(save_dir)
        return info_hash

    def tell_status(self, gid: str) -> dict[str, Any]:
        h = gid.upper()
        calls = [
            {"methodName": "d.name", "params": [h]},
            {"methodName": "d.size_bytes", "params": [h]},
            {"methodName": "d.completed_bytes", "params": [h]},
            {"methodName": "d.up.total", "params": [h]},
            {"methodName": "d.down.rate", "params": [h]},
            {"methodName": "d.up.rate", "params": [h]},
            {"methodName": "d.peers_connected", "params": [h]},
            {"methodName": "d.peers_complete", "params": [h]},
            {"methodName": "d.state", "params": [h]},
            {"methodName": "d.complete", "params": [h]},
            {"methodName": "d.message", "params": [h]},
            {"methodName": "d.is_meta", "params": [h]},
            {"methodName": "d.hashing", "params": [h]},
        ]

        def _missing_or_grace() -> dict[str, Any]:
            now_m = time.monotonic()
            with self._lock:
                meta = self._meta_times.get(h)
                last_meta_ts = self._last_is_meta.get(h, 0.0)
            in_add_grace = meta is not None and (now_m - meta[0]) < 5.0
            in_meta_handoff = last_meta_ts > 0.0 and (now_m - last_meta_ts) < 6.0
            if in_add_grace or in_meta_handoff:
                return _normalized_bt_status(
                    gid=h,
                    status="active",
                    total_bytes=0,
                    completed_bytes=0,
                    upload_bytes=0,
                    dl_bps=0,
                    ul_bps=0,
                    connections=0,
                    seeders=0,
                    name="",
                )
            return {"status": "removed"}

        try:
            res = self._scgi_call("system.multicall", calls)
        except xmlrpc.client.Fault:
            return _missing_or_grace()
        if not isinstance(res, list) or len(res) < 11:
            return _missing_or_grace()
        if any(isinstance(row, dict) and "faultCode" in row for row in res[:11]):
            return _missing_or_grace()

        def _val(idx: int, default: Any = 0) -> Any:
            if idx >= len(res):
                return default
            row = res[idx]
            return row[0] if isinstance(row, list) and row else default

        name = str(_val(0, "") or "")
        total = int(_val(1, 0) or 0)
        done = int(_val(2, 0) or 0)
        ul_bytes = int(_val(3, 0) or 0)
        dl_bps = int(_val(4, 0) or 0)
        ul_bps = int(_val(5, 0) or 0)
        peers = int(_val(6, 0) or 0)
        seeders = int(_val(7, 0) or 0)
        state = int(_val(8, 0) or 0)
        complete = int(_val(9, 0) or 0)
        msg = str(_val(10, "") or "")
        is_meta = int(_val(11, 0) or 0)
        hashing = int(_val(12, 0) or 0)

        if is_meta == 1:
            with self._lock:
                self._last_is_meta[h] = time.monotonic()
                do_meta_reann = bool(state) and _should_trigger_stall_reannounce(self._meta_times, h, peers, dl_bps)
            if do_meta_reann:
                try:
                    self._scgi_call("d.tracker_announce", h)
                except Exception:
                    pass
            return _normalized_bt_status(
                gid=h,
                status="active" if state else "paused",
                total_bytes=0,
                completed_bytes=0,
                upload_bytes=0,
                dl_bps=dl_bps,
                ul_bps=0,
                connections=peers,
                seeders=seeders,
                name="",
            )

        if hashing > 0:
            a_status = "active"
            if total > 0 and done >= total:
                done = max(0, total - 1)
        elif state == 0 and complete == 1:
            a_status = "complete"
        elif state == 0:
            a_status = "paused"
        else:
            a_status = "active"

        # Surface fatal disk/hash/storage errors while avoiding misclassifying paused/hashing torrents with transient notices
        msg_low = msg.lower()
        fatal_rt_tokens = (
            "no space",
            "disk full",
            "permission denied",
            "read-only",
            "input/output",
            "hash check",
            "storage error",
            "could not open",
            "could not create",
            "failed to open",
            "bad file",
            "invalid argument",
            "no such file",
            "file too large",
            "quota exceeded",
            "too many open files",
            "cannot allocate",
            "write failed",
        )
        if msg and state == 0 and complete == 0 and hashing == 0 and any(tok in msg_low for tok in fatal_rt_tokens):
            return {"status": "error", "errorMessage": msg}

        with self._lock:
            do_reann = a_status == "active" and complete == 0 and _should_trigger_stall_reannounce(self._meta_times, h, peers, dl_bps)
        if do_reann:
            try:
                self._scgi_call("d.tracker_announce", h)
            except Exception:
                pass

        return _normalized_bt_status(
            gid=h,
            status=a_status,
            total_bytes=total,
            completed_bytes=done,
            upload_bytes=ul_bytes,
            dl_bps=dl_bps,
            ul_bps=ul_bps,
            connections=peers,
            seeders=seeders,
            name=name,
        )

    def pause(self, gid: str) -> None:
        try:
            self._scgi_call("d.stop", gid.upper())
        except Exception:
            pass

    def unpause(self, gid: str) -> None:
        try:
            self._scgi_call("d.start", gid.upper())
        except Exception:
            pass

    def remove(self, gid: str, delete_files: bool = False) -> None:
        h = gid.upper()
        base_path_str = ""
        save_dir_str = ""
        t_name_str = ""
        is_meta = 0
        is_multi_file = 0
        with self._lock:
            recorded_save_dir = self._save_dirs.pop(h, "")
        if delete_files:
            try:
                is_meta = int(self._scgi_call("d.is_meta", h) or 0)
            except Exception:
                is_meta = 0
            try:
                base_path_str = str(self._scgi_call("d.base_path", h) or "").strip()
            except Exception:
                base_path_str = ""
            if recorded_save_dir:
                save_dir_str = recorded_save_dir
            else:
                try:
                    save_dir_str = str(self._scgi_call("d.directory", h) or "").strip()
                except Exception:
                    save_dir_str = ""
                try:
                    is_multi_file = int(self._scgi_call("d.is_multi_file", h) or 0)
                except Exception:
                    is_multi_file = 0
                if is_multi_file == 1:
                    try:
                        t_name_str = str(self._scgi_call("d.name", h) or "").strip()
                    except Exception:
                        t_name_str = ""
        with self._lock:
            self._meta_times.pop(h, None)
            self._last_is_meta.pop(h, None)
        try:
            self._scgi_call("d.stop", h)
        except Exception:
            pass
        try:
            self._scgi_call("d.erase", h)
        except Exception:
            pass
        if delete_files and is_meta == 0 and base_path_str and save_dir_str:
            p = Path(base_path_str)
            try:
                root_res = Path(save_dir_str).resolve()
                p_res = p.resolve()
                # For resumed multi-file torrents where d.directory == d.base_path (<save_dir>/<name>),
                # require d.name to be a safe single-component name matching p.name before promoting root_res.
                clean_tname = t_name_str.split("/")[-1].split("\\")[-1].strip()
                if (
                    not recorded_save_dir
                    and is_multi_file == 1
                    and p_res == root_res
                    and p.is_dir()
                    and clean_tname
                    and clean_tname not in (".", "..")
                    and clean_tname == t_name_str
                    and p.name == clean_tname
                    and p_res != Path("/")
                    and p_res != Path.home().resolve()
                ):
                    root_res = p_res.parent
                # Never delete the parent save directory itself (e.g. during metadata resolution or empty base_path)
                if p_res != root_res and p_res.is_relative_to(root_res):
                    if p.is_dir():
                        _safe_rmtree(p)
                    elif p.is_file():
                        p.unlink(missing_ok=True)
            except OSError:
                pass

    def update_global_limits(
        self,
        dl_limit_kbps: int,
        ul_limit_kbps: int,
        max_peers: int | None = None,
        sequential: bool | None = None,
        enable_dht: bool | None = None,
        require_encryption: bool | None = None,
        listen_port: int | None = None,
    ) -> None:
        with self._lock:
            if self._proc is None or self._proc.poll() is not None:
                return
            need_dht_bootstrap = bool(enable_dht) and not self._dht_bootstrapped
            if enable_dht is not None:
                self._enable_dht = bool(enable_dht)
            active_hashes = list(self._meta_times.keys())
        with self._settings_rpc_lock:
            try:
                self._scgi_call("throttle.global_down.max_rate.set_kb", "", max(0, int(dl_limit_kbps)))
                self._scgi_call("throttle.global_up.max_rate.set_kb", "", max(0, int(ul_limit_kbps)))
                if max_peers is not None:
                    peers_n = max(10, min(500, int(max_peers)))
                    min_peers_n = min(peers_n, max(20, peers_n // 2))
                    self._scgi_call("throttle.min_peers.normal.set", "", min_peers_n)
                    self._scgi_call("throttle.max_peers.normal.set", "", peers_n)
                    self._scgi_call("throttle.max_peers.seed.set", "", peers_n)
                    for h in active_hashes:
                        try:
                            self._scgi_call("d.peers_max.set", h, peers_n)
                        except Exception:
                            pass
                if enable_dht is not None:
                    self._scgi_call("dht.mode.set", "", "on" if enable_dht else "off")
                    self._scgi_call("protocol.pex.set", "", "yes" if enable_dht else "no")
                    if need_dht_bootstrap:
                        for node in (
                            "router.bittorrent.com:6881",
                            "dht.transmissionbt.com:6881",
                            "router.utorrent.com:6881",
                            "dht.libtorrent.org:25401",
                        ):
                            try:
                                self._scgi_call("dht.add_node", "", node)
                            except Exception:
                                pass
                        with self._lock:
                            self._dht_bootstrapped = True
                if require_encryption is not None:
                    enc_args = (
                        ("require", "require_RC4", "allow_incoming", "try_outgoing")
                        if require_encryption
                        else ("allow_incoming", "try_outgoing", "enable_retry")
                    )
                    self._scgi_call("protocol.encryption.set", "", *enc_args)
            except Exception:
                pass

    def shutdown(self) -> None:
        with self._lock:
            self._closed = True
            self._meta_times.clear()
            self._last_is_meta.clear()
            self._save_dirs.clear()
            self._dht_bootstrapped = False
            proc = self._proc
            if proc is not None:
                if proc.poll() is None and self._sock_path and os.path.exists(self._sock_path):
                    try:
                        self._scgi_call("system.shutdown.quick", "")
                        proc.wait(timeout=2.0)
                    except Exception:
                        pass
                if proc.poll() is None:
                    try:
                        proc.terminate()
                        proc.wait(timeout=1.5)
                    except Exception:
                        pass
                if proc.poll() is None:
                    try:
                        proc.kill()
                        proc.wait(timeout=1.0)
                    except Exception:
                        pass
                self._proc = None
            self._stop_pty_drain_locked()
            if self._tmp_dir:
                dht_src = Path(self._tmp_dir) / "session" / "rtorrent.dht_cache"
                if self._enable_dht and dht_src.is_file():
                    try:
                        raw_dht = dht_src.read_bytes()
                        if raw_dht:
                            _atomic_write_bytes(_rt_dht_cache_path(), raw_dht)
                    except OSError:
                        pass
                _safe_rmtree(self._tmp_dir)
                self._tmp_dir = ""
            self._sock_path = ""


def create_torrent_backend(
    preferred: str = "auto",
) -> LibtorrentSessionManager | QBittorrentRpcManager | TransmissionRpcManager | RtorrentSessionManager | Aria2RpcManager:
    """Return requested or best available BitTorrent engine (libtorrent > qBittorrent > Transmission > rTorrent > aria2c)."""
    chosen = resolve_torrent_engine_id(preferred)
    if chosen == "libtorrent":
        return LibtorrentSessionManager()
    if chosen == "qbittorrent":
        return QBittorrentRpcManager()
    if chosen == "transmission":
        return TransmissionRpcManager()
    if chosen == "rtorrent":
        return RtorrentSessionManager()
    return Aria2RpcManager()
