# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""In-app package version checker and updater for AetherDL dependencies."""

from __future__ import annotations

import importlib.metadata
import importlib.util
import json
import os
import platform
import re
import struct
import subprocess
import sys
import sysconfig
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable
from urllib.parse import unquote, urlparse

import httpx

from .net_utils import make_http_client, normalize_proxy_url
from .platform_utils import _host_path, find_binary
from .proxy_manager import _acquire_socks_http_relay, redact_proxy_secrets


MANAGED_PACKAGES: list[dict[str, str]] = [
    {
        "name": "yt-dlp",
        "role": "Universal Media Extractor (1,000+ sites & playlists)",
    },
    {
        "name": "yt-dlp-ejs",
        "role": "YouTube JS Challenge Solver Scripts",
    },
    {
        "name": "deno",
        "role": "JavaScript Runtime for YouTube Extraction",
    },
    {
        "name": "httpx",
        "role": "Multi-Chunk HTTP/HTTPS Download Engine",
    },
    {
        "name": "curl-cffi",
        "role": "Browser-TLS Impersonation Engine (Chrome JA3/JA4 & HTTP/2)",
    },
    {
        "name": "socksio",
        "role": "SOCKS5 / SOCKS5h Proxy Protocol Engine",
    },
    {
        "name": "beautifulsoup4",
        "role": "Deep Webpage Link Scraper",
    },
    {
        "name": "lxml",
        "role": "High-Speed HTML/XML Parser",
    },
    {
        "name": "cryptography",
        "role": "MEGA AES-CTR Streaming Decryption",
    },
    {
        "name": "certifi",
        "role": "TLS Root Certificates for Secure HTTPS",
    },
    {
        "name": "httpcore",
        "role": "Low-Level HTTP/1.1 & Connection Transport",
    },
    {
        "name": "zstandard",
        "role": "High-Speed Zstandard (.tar.zst / .tzst) Archive Decompression",
    },
    {
        "name": "py7zr",
        "role": "Pure-Python 7z / 7zAES Archive Extraction Fallback",
    },
]

MANAGED_PACKAGE_NAMES = {pkg["name"] for pkg in MANAGED_PACKAGES}
BINARY_ONLY_OPTIONAL_PACKAGES = frozenset({"deno", "py7zr"})
_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)


def _active_managed_packages() -> list[dict[str, str]]:
    """Return managed packages applicable to the running Python version (py7zr is unsupported on Python 3.14+)."""
    if sys.version_info < (3, 14):
        return list(MANAGED_PACKAGES)
    has_py7zr = importlib.util.find_spec("py7zr") is not None
    return [pkg for pkg in MANAGED_PACKAGES if pkg["name"] != "py7zr" or has_py7zr]


def _wheel_matches_platform(filename: str) -> bool:
    """Return True if a PEP 427 wheel filename matches the running Python version/ABI and OS/arch/libc."""
    if not filename.endswith(".whl"):
        return False
    parts = filename[:-4].split("-")
    if len(parts) not in (5, 6):
        return False
    py_tags = [t.strip().lower() for t in parts[-3].split(".") if t.strip()]
    abi_tags = [t.strip().lower() for t in parts[-2].split(".") if t.strip()]
    plat_tags = [t.strip().lower() for t in parts[-1].split(".") if t.strip()]
    if not py_tags or not abi_tags or not plat_tags:
        return False

    maj = int(sys.version_info[0])
    min_v = int(sys.version_info[1])
    cur_cp = f"cp{maj}{min_v}"
    cur_py = f"py{maj}"
    cur_py_full = f"py{maj}{min_v}"

    def _py_tag_matches(pt: str, *, allow_older_cp: bool, allow_older_py: bool) -> bool:
        if pt in (cur_py, cur_py_full, cur_cp):
            return True
        m_py = re.match(r"^(py|cp)(\d)(\d+)$", pt)
        if not m_py or int(m_py.group(2)) != maj:
            return False
        kind = m_py.group(1)
        tag_min = int(m_py.group(3))
        if kind == "py":
            return tag_min <= min_v if allow_older_py else tag_min == min_v
        return tag_min <= min_v if allow_older_cp else tag_min == min_v

    if "none" in abi_tags:
        abi_ok = any(_py_tag_matches(pt, allow_older_cp=False, allow_older_py=True) for pt in py_tags)
    elif "abi3" in abi_tags:
        abi_ok = any(
            pt == cur_py or (pt.startswith(f"cp{maj}") and _py_tag_matches(pt, allow_older_cp=True, allow_older_py=False))
            for pt in py_tags
        )
    else:
        is_gil_disabled = sysconfig.get_config_var("Py_GIL_DISABLED") == 1
        abi_ok = any(
            (
                a == f"{cur_cp}t"
                if is_gil_disabled
                else (a == cur_cp or (a.startswith(cur_cp) and a[len(cur_cp) :] in ("", "m")))
            )
            for a in abi_tags
        ) and any(_py_tag_matches(pt, allow_older_cp=False, allow_older_py=False) for pt in py_tags)
    if not abi_ok:
        return False

    if "any" in plat_tags:
        return True

    is_64bit = struct.calcsize("P") == 8
    raw_mach = (platform.machine() or (os.environ.get("PROCESSOR_ARCHITECTURE") or "")).strip().lower()
    if not raw_mach and hasattr(os, "uname"):
        try:
            raw_mach = str(os.uname().machine or "").strip().lower()
        except Exception:
            raw_mach = ""
    is_arm64 = raw_mach in ("aarch64", "arm64") or (raw_mach.startswith("armv8") and is_64bit)
    is_armv7 = raw_mach.startswith("armv7") or raw_mach in ("armv7l", "armv7a", "armhf") or (
        raw_mach.startswith("arm") and not is_64bit
    )

    if sys.platform == "win32":
        for pt in plat_tags:
            if not pt.startswith("win"):
                continue
            if is_arm64:
                if "arm64" in pt:
                    return True
            elif is_64bit:
                if pt == "win_amd64" or "amd64" in pt:
                    return True
            else:
                if pt == "win32":
                    return True
        return False

    if sys.platform == "darwin":
        for pt in plat_tags:
            if "macosx" not in pt:
                continue
            if is_arm64 and ("arm64" in pt or "universal2" in pt):
                return True
            if (not is_arm64) and ("x86_64" in pt or "universal2" in pt):
                return True
        return False

    libc_name_raw, libc_ver_raw = platform.libc_ver()
    libc_name = (libc_name_raw or "").strip().lower()
    cur_libc_ver: tuple[int, int] | None = None
    m_cur_lv = re.match(r"^(\d+)\.(\d+)", (libc_ver_raw or "").strip())
    if m_cur_lv:
        cur_libc_ver = (int(m_cur_lv.group(1)), int(m_cur_lv.group(2)))
    if "musl" in libc_name:
        is_musl = True
    elif libc_name == "glibc":
        is_musl = False
    else:
        try:
            is_musl = sys.platform.startswith("linux") and any(Path("/lib").glob("ld-musl-*.so*"))
        except OSError:
            is_musl = False

    for pt in plat_tags:
        if "linux" not in pt:
            continue
        if is_musl and "manylinux" in pt:
            continue
        if (not is_musl) and "musllinux" in pt:
            continue
        m_lx = re.match(r"^(manylinux|musllinux)_(\d+)_(\d+)_", pt)
        if m_lx and cur_libc_ver is not None:
            req_ver = (int(m_lx.group(2)), int(m_lx.group(3)))
            if req_ver > cur_libc_ver:
                continue
        if is_arm64 and is_64bit:
            if "aarch64" in pt:
                return True
        elif is_armv7:
            if "armv7l" in pt:
                return True
        elif is_64bit:
            if "x86_64" in pt or "amd64" in pt:
                return True
        else:
            if "i686" in pt or "i386" in pt:
                return True
    return False


def _win_no_window_kwargs() -> dict[str, Any]:
    if os.name == "nt" or sys.platform == "win32":
        return {"creationflags": _CREATE_NO_WINDOW}
    return {}


def _load_packaging_types() -> tuple[Any, Any] | None:
    """Import Version and SpecifierSet from packaging or pip._vendor.packaging."""
    try:
        from packaging.specifiers import SpecifierSet
        from packaging.version import Version

        return Version, SpecifierSet
    except Exception:
        pass
    try:
        from pip._vendor.packaging.specifiers import SpecifierSet  # type: ignore[import-not-found]
        from pip._vendor.packaging.version import Version  # type: ignore[import-not-found]

        return Version, SpecifierSet
    except Exception:
        return None


def get_updater_environment() -> dict[str, Any]:
    """Report whether in-app pip upgrades are supported in the running Python environment."""
    if bool(getattr(sys, "frozen", False)):
        return {
            "frozen": True,
            "in_venv": False,
            "externally_managed": False,
            "pip_available": False,
            "can_update_in_app": False,
            "releases_url": "https://github.com/N3K0CH1/AetherDL/releases",
            "hint": (
                "This standalone build bundles Python and all core dependencies. "
                "Download the latest installer or portable archive from GitHub Releases to update."
            ),
        }
    in_venv = sys.prefix != sys.base_prefix
    externally_managed = False
    if not in_venv and sys.platform != "win32":
        stdlib_dir = sysconfig.get_path("stdlib") or str(
            Path(sys.prefix) / "lib" / f"python{sys.version_info.major}.{sys.version_info.minor}"
        )
        externally_managed = (Path(stdlib_dir) / "EXTERNALLY-MANAGED").exists()
    pip_available = importlib.util.find_spec("pip") is not None
    can_update = pip_available and (in_venv or not externally_managed)
    hint = ""
    if not pip_available:
        hint = (
            "pip is not available in this Python environment; run 'python -m ensurepip --upgrade' or reinstall via run.bat."
            if sys.platform == "win32"
            else "pip is not available in this Python environment; update packages via your distro package manager or reinstall via the latest release installer (or ./install-desktop.sh into ~/.local/share/aether-dl)."
        )
    elif externally_managed:
        hint = "AetherDL is running outside its virtual environment on an externally-managed system Python; update packages via your distro package manager or reinstall via the latest release installer (or ./install-desktop.sh into ~/.local/share/aether-dl)."
    return {
        "frozen": False,
        "in_venv": in_venv,
        "externally_managed": externally_managed,
        "pip_available": pip_available,
        "can_update_in_app": can_update,
        "hint": hint,
    }


def parse_version_tuple(version_str: str | None) -> tuple[int, ...]:
    """Parse calver/semver strings like '2026.11.23' or '0.28.1rc1' into integer tuples."""
    if not version_str:
        return ()
    parts: list[int] = []
    for token in version_str.strip().split("."):
        match = re.match(r"^(\d+)", token)
        if match:
            parts.append(int(match.group(1)))
        else:
            break
    return tuple(parts)


def is_newer_version(latest: str | None, current: str | None) -> bool:
    """Return True if latest represents a strictly newer version than current."""
    if not latest or not current:
        return False
    pkg_types = _load_packaging_types()
    if pkg_types is not None:
        Version, _SpecifierSet = pkg_types
        try:
            return Version(latest.strip()) > Version(current.strip())
        except Exception:
            pass
    lat_t = parse_version_tuple(latest)
    cur_t = parse_version_tuple(current)
    if not lat_t or not cur_t:
        return latest.strip() != current.strip()
    max_len = max(len(lat_t), len(cur_t))
    lat_pad = lat_t + (0,) * (max_len - len(lat_t))
    cur_pad = cur_t + (0,) * (max_len - len(cur_t))
    if lat_pad != cur_pad:
        return lat_pad > cur_pad
    # Same numeric prefix: stable release is newer than a pre-release (a/b/rc/dev)
    pre_re = re.compile(r"(?:a|b|rc|dev)\d*$", re.IGNORECASE)
    lat_pre = bool(pre_re.search(latest.strip()))
    cur_pre = bool(pre_re.search(current.strip()))
    return (not lat_pre) and cur_pre


def _detect_system_deno_version() -> str | None:
    deno_bin: str | None = None
    if os.name == "nt" or sys.platform == "win32":
        win_cands: list[Path] = []
        meipass = str(getattr(sys, "_MEIPASS", "") or "").strip()
        if meipass:
            win_cands.append(_host_path(meipass) / "bin" / "deno.exe")
            win_cands.append(_host_path(meipass) / "deno.exe")
        exe_parent = _host_path(sys.executable).parent
        win_cands.extend(
            [
                exe_parent / "deno.exe",
                exe_parent / "Scripts" / "deno.exe",
                exe_parent / "bin" / "deno.exe",
            ]
        )
        user_profile = (os.environ.get("USERPROFILE") or os.path.expanduser("~")).strip()
        if user_profile:
            win_cands.append(_host_path(user_profile) / ".deno" / "bin" / "deno.exe")
        for cand in win_cands:
            if cand.is_file():
                deno_bin = str(cand)
                break
        if not deno_bin:
            deno_bin = find_binary("deno.exe") or find_binary("deno")
    else:
        venv_deno = Path(sys.executable).parent / "deno"
        home_deno = Path.home() / ".deno" / "bin" / "deno"
        if venv_deno.is_file() and os.access(venv_deno, os.X_OK):
            deno_bin = str(venv_deno)
        elif home_deno.is_file() and os.access(home_deno, os.X_OK):
            deno_bin = str(home_deno)
        else:
            deno_bin = find_binary("deno")
    if not deno_bin:
        return None
    try:
        proc = subprocess.run(
            [deno_bin, "--version"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=3,
            **_win_no_window_kwargs(),
        )
        if proc.returncode == 0:
            m = re.search(r"deno\s+(\d+\.\d+\.\d+)", proc.stdout)
            if m:
                return m.group(1)
    except Exception:
        pass
    return None


def get_installed_versions() -> dict[str, str | None]:
    """Read installed versions from sys.executable environment via a fresh subprocess (or in-process if frozen)."""
    names = [p["name"] for p in _active_managed_packages()]
    res: dict[str, str | None] | None = None
    if not bool(getattr(sys, "frozen", False)):
        script = (
            "import importlib.metadata, json, sys; "
            "out = {}; "
            "for n in sys.argv[1:]:\n"
            "    try:\n"
            "        out[n] = importlib.metadata.version(n)\n"
            "    except Exception:\n"
            "        out[n] = None\n"
            "print(json.dumps(out))"
        )
        try:
            proc = subprocess.run(
                [sys.executable, "-c", script, *names],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=6,
                check=True,
                **_win_no_window_kwargs(),
            )
            parsed = json.loads(proc.stdout.strip())
            if isinstance(parsed, dict):
                res = {n: parsed.get(n) for n in names}
        except Exception:
            pass

    if res is None:
        res = {}
        for n in names:
            try:
                res[n] = importlib.metadata.version(n)
            except Exception:
                res[n] = None
    if res.get("deno") is None:
        sys_deno = _detect_system_deno_version()
        if sys_deno:
            res["deno"] = sys_deno
    return res


def _select_compatible_pypi_version(payload: dict[str, Any]) -> str:
    """Pick the latest stable PyPI version compatible with the running Python."""
    fallback = str((payload.get("info") or {}).get("version") or "")
    releases = payload.get("releases")
    if not isinstance(releases, dict) or not releases:
        return fallback
    pkg_types = _load_packaging_types()
    if pkg_types is None:
        return fallback
    Version, SpecifierSet = pkg_types

    py_ver = Version(f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")
    best: tuple[Any, str] | None = None
    for ver_str, files in releases.items():
        if not isinstance(files, list) or not files:
            continue
        try:
            v = Version(ver_str)
        except Exception:
            continue
        if v.is_prerelease or v.is_devrelease:
            continue
        compat = False
        for f in files:
            if not isinstance(f, dict) or f.get("yanked"):
                continue
            req = f.get("requires_python")
            if not req:
                compat = True
                break
            try:
                if py_ver in SpecifierSet(str(req)):
                    compat = True
                    break
            except Exception:
                compat = True
                break
        if compat and (best is None or v > best[0]):
            best = (v, ver_str)
    return best[1] if best is not None else fallback


def _select_compatible_simple_version(pkg_name: str, payload: dict[str, Any]) -> str:
    """Pick the latest compatible stable version from a PEP 691 PyPI Simple JSON payload."""
    files = payload.get("files")
    if not isinstance(files, list) or not files:
        return ""
    pkg_types = _load_packaging_types()
    if pkg_types is None:
        return ""
    Version, SpecifierSet = pkg_types
    py_ver = Version(f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")
    norm_name = re.sub(r"[-_.]+", "_", pkg_name.strip().lower())
    name_parts = [p for p in re.split(r"[-_.]+", pkg_name.strip().lower()) if p]
    dist_prefix_re = (
        re.compile(r"^" + r"[-_.]+".join(re.escape(p) for p in name_parts) + r"-", re.IGNORECASE)
        if name_parts
        else None
    )
    best: tuple[Any, str] | None = None
    for f in files:
        if not isinstance(f, dict):
            continue
        # PEP 691: yanked is False when not yanked, or True / str (including "") when yanked
        yanked = f.get("yanked")
        if isinstance(yanked, str) or bool(yanked):
            continue
        fname = str(f.get("filename") or "")
        ver_raw = ""
        if fname.endswith(".whl"):
            if pkg_name in BINARY_ONLY_OPTIONAL_PACKAGES and not _wheel_matches_platform(fname):
                continue
            # PEP 427 wheel filename: {distribution}-{version}(-{build})?-{python}-{abi}-{platform}.whl
            parts = fname[:-4].split("-")
            if len(parts) in (5, 6) and re.sub(r"[-_.]+", "_", parts[0].lower()) == norm_name:
                ver_raw = parts[1]
        elif (fname.endswith(".tar.gz") or fname.endswith(".zip")) and pkg_name not in BINARY_ONLY_OPTIONAL_PACKAGES:
            base = fname[:-7] if fname.endswith(".tar.gz") else fname[:-4]
            if dist_prefix_re is not None:
                m = dist_prefix_re.match(base)
                if m:
                    ver_raw = base[m.end() :]
        if not ver_raw:
            continue
        try:
            v = Version(ver_raw)
        except Exception:
            continue
        if v.is_prerelease or v.is_devrelease:
            continue
        req = f.get("requires-python")
        if req:
            try:
                if py_ver not in SpecifierSet(str(req)):
                    continue
            except Exception:
                pass
        if best is None or v > best[0]:
            best = (v, str(v))
    return best[1] if best is not None else ""


def _proxy_secret_list(
    proxy_url: str | None = None,
    pip_proxy_url: str | None = None,
) -> list[str] | None:
    secrets: list[str] = []
    for raw in (proxy_url, pip_proxy_url):
        if not raw:
            continue
        try:
            pw = urlparse(str(raw).strip()).password
            if pw:
                secrets.append(pw)
                uq = unquote(pw)
                if uq and uq != pw:
                    secrets.append(uq)
        except Exception:
            pass
    return secrets or None


def _resolve_pip_proxy_arg(
    proxy_url: str | None = None,
    pip_proxy_url: str | None = None,
) -> str:
    """Return an HTTP/HTTPS proxy URL suitable for `pip install --proxy`, tunneling SOCKS5 via LocalSocksHttpRelay."""
    explicit = (pip_proxy_url or "").strip()
    raw_target = explicit or (proxy_url or "").strip()
    if not raw_target:
        return ""
    norm = normalize_proxy_url(raw_target)
    if not norm:
        return explicit
    parsed = urlparse(norm)
    scheme = (parsed.scheme or "").lower()
    if scheme in ("socks5", "socks5h") and parsed.hostname and parsed.port:
        relay = _acquire_socks_http_relay(
            socks_host=parsed.hostname,
            socks_port=int(parsed.port),
            username=unquote(parsed.username) if parsed.username is not None else "",
            password=unquote(parsed.password) if parsed.password is not None else "",
            remote_dns=True,
        )
        return relay.proxy_url
    return explicit if explicit else norm


def fetch_latest_pypi_version(
    pkg_name: str,
    client: httpx.Client | None = None,
    *,
    proxy_url: str | None = None,
) -> str:
    """Fetch the latest compatible stable version using lightweight PEP 691 Simple JSON (fallback: /pypi/<pkg>/json)."""
    simple_url = f"https://pypi.org/simple/{pkg_name}/"
    legacy_url = f"https://pypi.org/pypi/{pkg_name}/json"
    simple_hdrs = {"Accept": "application/vnd.pypi.simple.v1+json"}

    def _query(cli: httpx.Client) -> str:
        if pkg_name in BINARY_ONLY_OPTIONAL_PACKAGES:
            s_resp = cli.get(simple_url, headers=simple_hdrs)
            s_resp.raise_for_status()
            return _select_compatible_simple_version(pkg_name, s_resp.json())
        try:
            s_resp = cli.get(simple_url, headers=simple_hdrs)
            if s_resp.status_code == 200:
                picked = _select_compatible_simple_version(pkg_name, s_resp.json())
                if picked:
                    return picked
        except Exception:
            pass
        resp = cli.get(legacy_url)
        resp.raise_for_status()
        return _select_compatible_pypi_version(resp.json())

    if client is not None:
        return _query(client)

    with make_http_client(
        proxy_url=proxy_url,
        target_url="https://pypi.org/simple/",
        timeout=httpx.Timeout(10.0, connect=5.0),
        follow_redirects=True,
        **_updater_env_kw(proxy_url),
    ) as c:
        return _query(c)


def _updater_env_kw(proxy_url: str | None) -> dict[str, Any]:
    """The updater (unlike downloads) honors the system proxy environment when AetherDL's own proxy is off."""
    return {} if normalize_proxy_url(proxy_url) else {"trust_env": True}


def check_package_updates(
    fetch_fn: Callable[[str], str] | None = None,
    *,
    proxy_url: str | None = None,
) -> dict[str, Any]:
    """Compare installed managed packages against latest PyPI releases."""
    active_pkgs = _active_managed_packages()
    installed = get_installed_versions()
    results: list[dict[str, Any]] = []
    extra_secrets = _proxy_secret_list(proxy_url)

    def check_one(pkg: dict[str, str], client: httpx.Client | None) -> dict[str, Any]:
        name = pkg["name"]
        current = installed.get(name)
        try:
            latest = (
                fetch_fn(name)
                if fetch_fn is not None
                else fetch_latest_pypi_version(name, client, proxy_url=proxy_url)
            )
            if current is None:
                status = "not_installed"
                update_avail = bool(latest)
            elif is_newer_version(latest, current):
                status = "update_available"
                update_avail = True
            else:
                status = "up_to_date"
                update_avail = False
            return {
                "name": name,
                "role": pkg["role"],
                "current_version": current,
                "latest_version": latest or None,
                "update_available": update_avail,
                "status": status,
                "error": "",
            }
        except Exception as exc:
            return {
                "name": name,
                "role": pkg["role"],
                "current_version": current,
                "latest_version": None,
                "update_available": False,
                "status": "error",
                "error": redact_proxy_secrets(str(exc), extra_secrets)[:180],
            }

    if fetch_fn is not None:
        with ThreadPoolExecutor(max_workers=4) as pool:
            futures = [pool.submit(check_one, pkg, None) for pkg in active_pkgs]
            for fut in futures:
                results.append(fut.result())
    else:
        with make_http_client(
            proxy_url=proxy_url,
            target_url="https://pypi.org/simple/",
            timeout=httpx.Timeout(8.0, connect=5.0),
            follow_redirects=True,
            **_updater_env_kw(proxy_url),
        ) as client:
            with ThreadPoolExecutor(max_workers=4) as pool:
                futures = [pool.submit(check_one, pkg, client) for pkg in active_pkgs]
                for fut in futures:
                    results.append(fut.result())

    updates_count = sum(1 for r in results if r["update_available"])
    env_info = get_updater_environment()
    return {
        "checked_at": time.time(),
        "updates_available": updates_count,
        "packages": results,
        "environment": env_info,
    }


_update_lock = threading.Lock()


def update_packages(
    package_names: list[str],
    *,
    proxy_url: str | None = None,
    pip_proxy_url: str | None = None,
) -> dict[str, Any]:
    """Upgrade one or more whitelisted managed packages using pip inside sys.executable."""
    if not package_names:
        raise ValueError("No packages specified for update")

    valid_names: list[str] = []
    for raw in package_names:
        name = str(raw).strip()
        if name not in MANAGED_PACKAGE_NAMES:
            raise ValueError(f"Package '{name}' is not in the managed package whitelist")
        if name not in valid_names:
            valid_names.append(name)

    if not _update_lock.acquire(blocking=False):
        return {
            "ok": False,
            "updated_names": [],
            "restart_recommended": False,
            "output_tail": "",
            "error": "Another package update is already in progress",
        }

    try:
        env_info = get_updater_environment()
        if not env_info["can_update_in_app"]:
            return {
                "ok": False,
                "updated_names": [],
                "restart_recommended": False,
                "output_tail": "",
                "error": env_info["hint"],
            }
        before_vers = get_installed_versions()
        core_names = [n for n in valid_names if n not in BINARY_ONLY_OPTIONAL_PACKAGES]
        opt_bin_names = [n for n in valid_names if n in BINARY_ONLY_OPTIONAL_PACKAGES]
        eff_pip_proxy = _resolve_pip_proxy_arg(proxy_url, pip_proxy_url)
        extra_secrets = _proxy_secret_list(proxy_url, eff_pip_proxy)
        base_pip = [
            sys.executable,
            "-m",
            "pip",
            "install",
            "--upgrade",
            "--prefer-binary",
            "--no-input",
            "--disable-pip-version-check",
        ]
        pip_env: dict[str, str] = dict(os.environ)
        if eff_pip_proxy:
            # AetherDL's own proxy wins over ambient system proxy env vars; pass it via PIP_PROXY (never argv,
            # which would expose credentials in the process list). Without an AetherDL proxy, pip keeps honoring
            # the system/corporate proxy environment.
            for env_k in (
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "ALL_PROXY",
                "NO_PROXY",
                "http_proxy",
                "https_proxy",
                "all_proxy",
                "no_proxy",
                "PIP_PROXY",
            ):
                pip_env.pop(env_k, None)
            pip_env["PIP_PROXY"] = eff_pip_proxy
        output_chunks: list[str] = []
        succeeded_names: list[str] = []
        optional_warnings: list[str] = []

        if core_names:
            run_kw_core: dict[str, Any] = {
                "stdin": subprocess.DEVNULL,
                "capture_output": True,
                "text": True,
                "timeout": 180,
                **_win_no_window_kwargs(),
            }
            if pip_env is not None:
                run_kw_core["env"] = pip_env
            try:
                proc = subprocess.run(
                    [*base_pip, *core_names],
                    **run_kw_core,
                )
            except (subprocess.TimeoutExpired, OSError) as exc:
                return {
                    "ok": False,
                    "updated_names": [],
                    "restart_recommended": False,
                    "output_tail": "",
                    "error": redact_proxy_secrets(f"Package update failed: {exc}", extra_secrets),
                }
            out_core = "\n".join(line for line in [proc.stdout.strip(), proc.stderr.strip()] if line)
            if out_core:
                output_chunks.append(redact_proxy_secrets(out_core, extra_secrets))
            if proc.returncode != 0:
                tail = redact_proxy_secrets("\n".join(out_core.splitlines()[-12:]), extra_secrets) if out_core else ""
                return {
                    "ok": False,
                    "updated_names": [],
                    "restart_recommended": False,
                    "output_tail": tail,
                    "error": tail or f"pip exited with code {proc.returncode}",
                }
            succeeded_names.extend(core_names)

        # Install binary-only optional packages (e.g. deno) separately with --only-binary=:all:
        # so an unavailable platform wheel never blocks yt-dlp/httpx updates.
        for opt_pkg in opt_bin_names:
            run_kw_opt: dict[str, Any] = {
                "stdin": subprocess.DEVNULL,
                "capture_output": True,
                "text": True,
                "timeout": 120,
                **_win_no_window_kwargs(),
            }
            if pip_env is not None:
                run_kw_opt["env"] = pip_env
            try:
                proc_opt = subprocess.run(
                    [*base_pip, "--only-binary=:all:", opt_pkg],
                    **run_kw_opt,
                )
            except (subprocess.TimeoutExpired, OSError) as exc:
                optional_warnings.append(redact_proxy_secrets(f"{opt_pkg}: {exc}", extra_secrets))
                continue
            out_opt = "\n".join(line for line in [proc_opt.stdout.strip(), proc_opt.stderr.strip()] if line)
            if out_opt:
                output_chunks.append(redact_proxy_secrets(out_opt, extra_secrets))
            if proc_opt.returncode == 0:
                succeeded_names.append(opt_pkg)
            else:
                low_opt = out_opt.lower()
                if "no matching distribution" in low_opt or "could not find a version" in low_opt:
                    optional_warnings.append(f"{opt_pkg}: no prebuilt binary wheel available for this platform")
                else:
                    last_err = next((ln.strip() for ln in reversed(out_opt.splitlines()) if ln.strip()), "")
                    optional_warnings.append(
                        redact_proxy_secrets(
                            f"{opt_pkg}: {last_err or f'pip exited with code {proc_opt.returncode}'}",
                            extra_secrets,
                        )
                    )

        if "deno" in succeeded_names:
            try:
                from .platform_utils import detect_js_runtimes

                detect_js_runtimes(force_refresh=True)
            except Exception:
                pass

        combined_output = "\n".join(output_chunks)
        tail = "\n".join(combined_output.splitlines()[-12:]) if combined_output else ""

        if not succeeded_names and optional_warnings:
            return {
                "ok": False,
                "updated_names": [],
                "restart_recommended": False,
                "output_tail": tail,
                "error": "; ".join(optional_warnings),
            }

        check_res = check_package_updates(proxy_url=proxy_url or pip_proxy_url)
        after_vers = {p["name"]: p.get("current_version") for p in check_res.get("packages") or []}
        actually_changed = any(after_vers.get(n) != before_vers.get(n) for n in succeeded_names)
        return {
            "ok": True,
            "updated_names": succeeded_names,
            "warnings": optional_warnings,
            "restart_recommended": actually_changed,
            "output_tail": tail,
            "error": "",
            **check_res,
        }
    finally:
        _update_lock.release()
