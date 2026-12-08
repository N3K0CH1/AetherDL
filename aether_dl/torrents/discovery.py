# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""BitTorrent engine binary/library discovery and `.torrent` / `magnet:?` LinkGrabber analysis."""

from __future__ import annotations

import base64
import ctypes
import ctypes.util
import glob
import os
import re
import shutil
import site
import subprocess
import sys
import threading
from typing import Any

try:
    import pty
except ImportError:  # pragma: no cover - unavailable on Windows
    pty = None  # type: ignore[assignment]

from ..fs_io import _WIN_CREATE_NO_WINDOW, _safe_which
from ..models import GrabbedItem
from ..net_utils import infer_category
from ..platform_utils import (
    find_binary as _platform_find_binary,
    search_prefixes as _platform_search_prefixes,
)
from .bencode import (
    _bdecode_next,
    _extract_root_trackers,
    _looks_like_private_magnet,
    _normalize_infohash_hex,
    fetch_magnet_torrent_bytes,
    inject_trackers_into_torrent,
    parse_magnet_url,
    parse_torrent_bytes,
)
from .common import (
    VALID_TORRENT_ENGINES,
    _max_magnet_torrent_bytes,
    _read_bounded_torrent_bytes,
    _resolve_local_torrent_path,
    _te_attr,
)

_VERSION_CACHE_LOCK = threading.Lock()
_BINARY_VERSION_CACHE: dict[tuple[str, int, str], str] = {}
_LIBTORRENT_IMPORT_LOCK = threading.Lock()
_LIBTORRENT_IMPORT_FAILED = False
_LT_IMPORT_FAILED_BASELINE = False


def _sync_libtorrent_import_failed(val: bool) -> None:
    global _LIBTORRENT_IMPORT_FAILED, _LT_IMPORT_FAILED_BASELINE
    flag = bool(val)
    _LIBTORRENT_IMPORT_FAILED = flag
    _LT_IMPORT_FAILED_BASELINE = flag
    for mod_name in ("aether_dl.torrent_engine", "aether_dl.torrents"):
        mod = sys.modules.get(mod_name)
        if mod is not None:
            setattr(mod, "_LIBTORRENT_IMPORT_FAILED", flag)


def _read_libtorrent_import_failed() -> bool:
    baseline = _LT_IMPORT_FAILED_BASELINE
    if bool(_LIBTORRENT_IMPORT_FAILED) != baseline:
        _sync_libtorrent_import_failed(_LIBTORRENT_IMPORT_FAILED)
        return _LIBTORRENT_IMPORT_FAILED
    for mod_name in ("aether_dl.torrent_engine", "aether_dl.torrents"):
        mod = sys.modules.get(mod_name)
        if mod is not None:
            ext_val = getattr(mod, "_LIBTORRENT_IMPORT_FAILED", baseline)
            if isinstance(ext_val, bool) and ext_val != baseline:
                _sync_libtorrent_import_failed(ext_val)
                return ext_val
    return _LIBTORRENT_IMPORT_FAILED

_ORIG_PLATFORM_FIND_BINARY = _platform_find_binary
_ORIG_PLATFORM_SEARCH_PREFIXES = _platform_search_prefixes
_ORIG_PTY = pty
_ORIG_FETCH_MAGNET = fetch_magnet_torrent_bytes


def _search_prefixes() -> list[str]:
    """Return deduplicated existing filesystem prefixes for distro, Homebrew, Nix, Guix & user installs."""
    fn = _te_attr(
        "_platform_search_prefixes",
        _platform_search_prefixes,
        _ORIG_PLATFORM_SEARCH_PREFIXES,
        "aether_dl.platform_utils:search_prefixes",
    )
    return fn()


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
    plat_find_fn = _te_attr(
        "_platform_find_binary",
        _platform_find_binary,
        _ORIG_PLATFORM_FIND_BINARY,
        "aether_dl.platform_utils:find_binary",
    )
    found = plat_find_fn(name)
    if found:
        return found
    if os.name == "nt" and name and not name.lower().endswith(".exe"):
        exe_name = f"{name}.exe"
        found_exe = plat_find_fn(exe_name) or _safe_which(exe_name)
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


def _import_libtorrent() -> Any | None:
    """Import python-libtorrent (libtorrent-rasterbar) across distro, Homebrew, Nix & user paths."""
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
        if _read_libtorrent_import_failed():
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

        for prefix in _te_attr('_search_prefixes', _search_prefixes, _ORIG_SEARCH_PREFIXES)():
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
        _sync_libtorrent_import_failed(True)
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
    for prefix in _te_attr('_search_prefixes', _search_prefixes, _ORIG_SEARCH_PREFIXES)():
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
        found_lt = _safe_find_library("torrent")
        if found_lt and "rasterbar" not in found_lt.lower():
            rakshasa_so = True
    return {"rasterbar_so": rasterbar_so, "rakshasa_so": rakshasa_so}


def has_aria2c() -> bool:
    return _call_find_binary("aria2c") is not None


def has_libtorrent() -> bool:
    return _call_import_libtorrent() is not None


def has_qbittorrent() -> bool:
    return _call_find_qbittorrent_binary() is not None


def has_transmission() -> bool:
    return _call_find_binary("transmission-daemon") is not None


def has_rtorrent() -> bool:
    eff_pty = _te_attr("pty", pty, _ORIG_PTY, "aether_dl.torrents.discovery")
    if os.name == "nt" or eff_pty is None:
        return False
    return _call_find_binary("rtorrent") is not None


def has_torrent_engine() -> bool:
    return (
        _te_attr("has_libtorrent", has_libtorrent, _ORIG_HAS_LIBTORRENT)()
        or _te_attr("has_qbittorrent", has_qbittorrent, _ORIG_HAS_QBITTORRENT)()
        or _te_attr("has_transmission", has_transmission, _ORIG_HAS_TRANSMISSION)()
        or _te_attr("has_rtorrent", has_rtorrent, _ORIG_HAS_RTORRENT)()
        or _te_attr("has_aria2c", has_aria2c, _ORIG_HAS_ARIA2C)()
    )


def _read_windows_pe_file_version(path: str) -> str | None:
    """Read Windows PE VS_FIXEDFILEINFO version via Win32 version.dll without spawning a GUI binary."""
    windll = getattr(ctypes, "windll", None)
    if windll is None or not hasattr(windll, "version"):
        return None
    try:
        ver_dll = windll.version
        get_size = ver_dll.GetFileVersionInfoSizeW
        get_size.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint32)]
        get_size.restype = ctypes.c_uint32
        dummy = ctypes.c_uint32(0)
        size = int(get_size(path, ctypes.byref(dummy)) or 0)
        if size <= 0 or size > 4 * 1024 * 1024:
            return None
        buf = ctypes.create_string_buffer(size)
        get_info = ver_dll.GetFileVersionInfoW
        get_info.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
        get_info.restype = ctypes.c_int
        if not get_info(path, 0, size, buf):
            return None

        class _VsFixedFileInfo(ctypes.Structure):
            _fields_ = [
                ("dwSignature", ctypes.c_uint32),
                ("dwStrucVersion", ctypes.c_uint32),
                ("dwFileVersionMS", ctypes.c_uint32),
                ("dwFileVersionLS", ctypes.c_uint32),
                ("dwProductVersionMS", ctypes.c_uint32),
                ("dwProductVersionLS", ctypes.c_uint32),
                ("dwFileFlagsMask", ctypes.c_uint32),
                ("dwFileFlags", ctypes.c_uint32),
                ("dwFileOS", ctypes.c_uint32),
                ("dwFileType", ctypes.c_uint32),
                ("dwFileSubtype", ctypes.c_uint32),
                ("dwFileDateMS", ctypes.c_uint32),
                ("dwFileDateLS", ctypes.c_uint32),
            ]

        query_val = ver_dll.VerQueryValueW
        query_val.argtypes = [
            ctypes.c_void_p,
            ctypes.c_wchar_p,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_uint),
        ]
        query_val.restype = ctypes.c_int
        lp_buf = ctypes.c_void_p()
        u_len = ctypes.c_uint(0)
        if not query_val(buf, "\\", ctypes.byref(lp_buf), ctypes.byref(u_len)):
            return None
        if not lp_buf.value or int(u_len.value) < ctypes.sizeof(_VsFixedFileInfo):
            return None
        ffi = ctypes.cast(lp_buf, ctypes.POINTER(_VsFixedFileInfo)).contents
        if int(ffi.dwSignature) != 0xFEEF04BD:
            return None
        major = (int(ffi.dwFileVersionMS) >> 16) & 0xFFFF
        minor = int(ffi.dwFileVersionMS) & 0xFFFF
        patch = (int(ffi.dwFileVersionLS) >> 16) & 0xFFFF
        build = int(ffi.dwFileVersionLS) & 0xFFFF
        if major == 0 and minor == 0 and patch == 0 and build == 0:
            return None
        return f"{major}.{minor}.{patch}" if build == 0 else f"{major}.{minor}.{patch}.{build}"
    except Exception:
        return None


def _is_windows_gui_qbittorrent(path: str) -> bool:
    """Return True when `path` points to desktop Windows `qbittorrent.exe` (which pops up a modal error on `--version`)."""
    stem = os.path.splitext(os.path.basename(path or ""))[0].lower()
    return (os.name == "nt" or sys.platform == "win32") and stem == "qbittorrent"


def _probe_binary_version(cmd: list[str], fallback: str = "Installed") -> str:
    """Run a fast CLI version probe once and cache its parsed version string keyed by binary mtime."""
    exe = cmd[0]
    path = (
        _call_find_qbittorrent_binary()
        if (exe == "qbittorrent-nox" and os.name == "nt")
        else _call_find_binary(exe)
    )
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
    if _is_windows_gui_qbittorrent(path):
        # Desktop Windows qbittorrent.exe (Qt GUI) does NOT accept --version and displays a modal error popup.
        # Read PE VS_FIXEDFILEINFO metadata in-process instead of spawning the GUI executable.
        pe_ver = _read_windows_pe_file_version(path)
        ver = pe_ver or fallback
        with _VERSION_CACHE_LOCK:
            _BINARY_VERSION_CACHE[cache_key] = ver
        return ver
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
    if force_refresh:
        with _LIBTORRENT_IMPORT_LOCK:
            _sync_libtorrent_import_failed(False)
    pref = (preferred or "auto").strip().lower()
    if pref not in VALID_TORRENT_ENGINES:
        pref = "auto"

    sys_libs = _te_attr('detect_system_libtorrent_libs', detect_system_libtorrent_libs, _ORIG_DETECT_SYS_LIBS)()

    lt_avail = _te_attr("has_libtorrent", has_libtorrent, _ORIG_HAS_LIBTORRENT)()
    lt_mod = _call_import_libtorrent() if lt_avail else None
    lt_ver = f"v{getattr(lt_mod, '__version__', 'installed')}" if lt_avail else "Not installed"

    qb_avail = _te_attr('has_qbittorrent', has_qbittorrent, _ORIG_HAS_QBITTORRENT)()
    qb_ver = _call_probe_binary_version(["qbittorrent-nox", "--version"]) if qb_avail else "Not installed"

    tr_avail = _te_attr('has_transmission', has_transmission, _ORIG_HAS_TRANSMISSION)()
    tr_ver = _call_probe_binary_version(["transmission-daemon", "--version"]) if tr_avail else "Not installed"

    rt_avail = _te_attr('has_rtorrent', has_rtorrent, _ORIG_HAS_RTORRENT)()
    rt_ver = _call_probe_binary_version(["rtorrent", "-h"]) if rt_avail else "Not installed"

    aria_avail = _te_attr("has_aria2c", has_aria2c, _ORIG_HAS_ARIA2C)()
    aria_ver = _call_probe_binary_version(["aria2c", "--version"]) if aria_avail else "Not installed"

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
    det_fn = _te_attr("detect_torrent_engines", detect_torrent_engines, _ORIG_DETECT_ENGINES)
    return str(det_fn(preferred).get("active_engine") or "none")


_ORIG_SEARCH_PREFIXES = _search_prefixes
_ORIG_FIND_BINARY = _find_binary
_ORIG_FIND_QB_BINARY = _find_qbittorrent_binary
_ORIG_IMPORT_LIBTORRENT = _import_libtorrent
_ORIG_DETECT_SYS_LIBS = detect_system_libtorrent_libs
_ORIG_DETECT_ENGINES = detect_torrent_engines
_ORIG_PROBE_VERSION = _probe_binary_version
_ORIG_HAS_ARIA2C = has_aria2c
_ORIG_HAS_LIBTORRENT = has_libtorrent
_ORIG_HAS_QBITTORRENT = has_qbittorrent
_ORIG_HAS_TRANSMISSION = has_transmission
_ORIG_HAS_RTORRENT = has_rtorrent
_ORIG_HAS_TORRENT_ENGINE = has_torrent_engine


def _call_find_binary(name: str) -> str | None:
    return _te_attr("_find_binary", _find_binary, _ORIG_FIND_BINARY)(name)


def _call_find_qbittorrent_binary() -> str | None:
    return _te_attr("_find_qbittorrent_binary", _find_qbittorrent_binary, _ORIG_FIND_QB_BINARY)()


def _call_import_libtorrent() -> Any:
    return _te_attr("_import_libtorrent", _import_libtorrent, _ORIG_IMPORT_LIBTORRENT)()


def _call_probe_binary_version(*args: Any, **kwargs: Any) -> str:
    return _te_attr("_probe_binary_version", _probe_binary_version, _ORIG_PROBE_VERSION)(*args, **kwargs)


def analyze_torrent_source(
    url_or_path: str,
    raw_bytes: bytes | None = None,
    *,
    proxy_url: str | None = None,
    allow_network_cache: bool = True,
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
        if allow_network_cache and not _looks_like_private_magnet(meta.get("trackers") or []):
            cached_raw = _te_attr(
                "fetch_magnet_torrent_bytes",
                fetch_magnet_torrent_bytes,
                _ORIG_FETCH_MAGNET,
                "aether_dl.torrents.bencode",
            )(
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
        max_tb = _max_magnet_torrent_bytes()
        if raw_bytes is None:
            raw_bytes = _read_bounded_torrent_bytes(
                _resolve_local_torrent_path(url_or_path),
                max_tb,
            )
        elif len(raw_bytes) > max_tb:
            raise ValueError(
                f"Torrent file exceeds the {max_tb // (1024 * 1024)} MiB safety limit"
            )
        meta = parse_torrent_bytes(raw_bytes)
        fname = meta["name"]
        sz = meta["total_size"]
        b64 = base64.b64encode(raw_bytes).decode("ascii")
        resolved = f"torrent-b64://{b64}"
        cat = infer_category(fname) if len(meta["files"]) == 1 else "archive"

    if not _te_attr("has_torrent_engine", has_torrent_engine, _ORIG_HAS_TORRENT_ENGINE)():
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

