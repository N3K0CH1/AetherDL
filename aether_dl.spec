# -*- mode: python ; coding: utf-8 -*-
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""PyInstaller specification for standalone Windows 10/11 AetherDL builds."""

import os
import shutil
import sys
import sysconfig
from pathlib import Path
from PyInstaller.utils.hooks import (
    collect_all,
    collect_data_files,
    collect_submodules,
    copy_metadata,
)

ROOT_DIR = Path(SPECPATH).resolve()
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

bundled_datas = [
    (str(ROOT_DIR / "aether_dl" / "ui"), "aether_dl/ui"),
    (str(ROOT_DIR / "aether_dl" / "capture" / "js"), "aether_dl/capture/js"),
    (str(ROOT_DIR / "assets" / "icons"), "assets/icons"),
    (str(ROOT_DIR / "LICENSE"), "."),
    (str(ROOT_DIR / "NOTICE"), "."),
]
bundled_binaries = []


def _resolve_deno_binary(root_dir: Path) -> Path | None:
    """Locate standalone `deno.exe` across staged build dir, `deno` wheel, Python Scripts/bin, and PATH."""
    candidates: list[Path] = [root_dir / "build" / "win-bin" / "deno.exe"]

    try:
        import deno as _deno_pkg  # type: ignore[import-not-found]

        find_fn = getattr(_deno_pkg, "find_deno_bin", None)
        if callable(find_fn):
            pkg_bin = str(find_fn() or "").strip()
            if pkg_bin:
                candidates.append(Path(pkg_bin))
    except Exception:
        pass

    search_bases: list[Path] = []
    for raw_base in (
        Path(sys.executable).parent,
        Path(sys.executable).resolve().parent,
        Path(sys.prefix),
        Path(sys.prefix).resolve(),
    ):
        if raw_base not in search_bases:
            search_bases.append(raw_base)
    for base in search_bases:
        candidates.extend(
            [
                base / "Scripts" / "deno.exe",
                base / "bin" / "deno.exe",
                base / "deno.exe",
            ]
        )

    scripts_cfg = sysconfig.get_path("scripts")
    if scripts_cfg:
        candidates.append(Path(scripts_cfg) / "deno.exe")

    for which_name in ("deno.exe", "deno"):
        try:
            found = shutil.which(which_name)
        except AttributeError:
            found = None
        if found:
            fp = Path(found)
            if fp.suffix.lower() not in (".cmd", ".bat", ".ps1"):
                candidates.append(fp)

    user_home = Path(os.environ.get("USERPROFILE") or str(Path.home()))
    candidates.append(user_home / ".deno" / "bin" / "deno.exe")

    for cand in candidates:
        try:
            if cand.is_file():
                return cand.resolve()
        except OSError:
            continue
    return None


_resolved_deno = _resolve_deno_binary(ROOT_DIR)
if _resolved_deno is not None:
    bundled_binaries.append((str(_resolved_deno), "bin"))

# Include any additional staged Windows helper binaries inside _MEIPASS/bin without duplicating deno.exe
staged_win_bin = ROOT_DIR / "build" / "win-bin"
if staged_win_bin.is_dir():
    for staged_item in sorted(staged_win_bin.iterdir()):
        if not staged_item.is_file():
            continue
        if _resolved_deno is not None and staged_item.name.lower() == _resolved_deno.name.lower():
            continue
        bundled_binaries.append((str(staged_item.resolve()), "bin"))

hidden_imports = [
    "aether_dl",
    "aether_dl.main",
    "aether_dl.window_common",
    "aether_dl.win_window",
    "aether_dl.bridge",
    "aether_dl.bridge_pkg",
    "aether_dl.database",
    "aether_dl.downloader",
    "aether_dl.fs_io",
    "aether_dl.archives",
    "aether_dl.engine",
    "aether_dl.capture",
    "aether_dl.torrents",
    "aether_dl.resolvers",
    "aether_dl.mega_engine",
    "aether_dl.torrent_engine",
    "aether_dl.web_capture",
    "aether_dl.host_resolvers",
    "aether_dl.link_analyzer",
    "aether_dl.cookies",
    "aether_dl.debrid",
    "aether_dl.models",
    "aether_dl.net_utils",
    "aether_dl.platform_utils",
    "aether_dl.proxy_manager",
    "aether_dl.quotas",
    "aether_dl.updater",
    "webview",
    "webview.platforms.edgechromium",
    "webview.platforms.winforms",
    "clr",
    "clr_loader",
    "pythonnet",
    "cffi",
    "_cffi_backend",
    "certifi",
    "httpx",
    "curl_cffi",
    "curl_cffi.requests",
    "httpcore",
    "h11",
    "anyio",
    "idna",
    "socksio",
    "bs4",
    "soupsieve",
    "lxml",
    "lxml.etree",
    "lxml._elementpath",
    "cryptography",
    "sqlite3",
    "yt_dlp",
    "yt_dlp_ejs",
    "py7zr",
    "zstandard",
    "zstandard.backend_c",
    "brotli",
    "_brotli",
    "bcj",
    "bcj._bcj",
    "_bcj",
    "pyppmd",
    "pyppmd.c._ppmd",
    "_ppmd",
    "pyzstd",
    "pyzstd.c._zstd",
    "inflate64",
    "inflate64._inflate64",
    "_inflate64",
    "psutil",
    "texttable",
]

for pkg_name in (
    "webview",
    "curl_cffi",
    "pythonnet",
    "clr_loader",
    "yt_dlp_ejs",
    "py7zr",
    "zstandard",
    "Cryptodome",
    "bcj",
    "pyppmd",
    "pyzstd",
    "inflate64",
    "multivolumefile",
    "brotli",
    "psutil",
    "texttable",
):
    try:
        p_datas, p_bins, p_hidden = collect_all(pkg_name)
        bundled_datas.extend(p_datas)
        bundled_binaries.extend(p_bins)
        hidden_imports.extend(p_hidden)
    except Exception:
        pass

for data_pkg in ("certifi",):
    try:
        bundled_datas.extend(collect_data_files(data_pkg))
    except Exception:
        pass

for dist_name in (
    "yt-dlp",
    "yt-dlp-ejs",
    "httpx",
    "curl-cffi",
    "httpcore",
    "socksio",
    "beautifulsoup4",
    "lxml",
    "cryptography",
    "certifi",
    "pywebview",
    "pythonnet",
    "clr-loader",
    "py7zr",
    "zstandard",
    "pycryptodomex",
    "pybcj",
    "pyppmd",
    "pyzstd",
    "inflate64",
    "multivolumefile",
    "brotli",
    "psutil",
    "texttable",
):
    try:
        bundled_datas.extend(copy_metadata(dist_name))
    except Exception:
        pass

for sub_pkg in ("aether_dl", "yt_dlp_ejs"):
    try:
        hidden_imports.extend(collect_submodules(sub_pkg))
    except Exception:
        pass

hidden_imports = [m for m in hidden_imports if m != "aether_dl.app_window"]

a = Analysis(
    [str(ROOT_DIR / "scripts" / "pyinstaller_entry.py")],
    pathex=[str(ROOT_DIR)],
    binaries=bundled_binaries,
    datas=bundled_datas,
    hiddenimports=hidden_imports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["gi", "tkinter", "pytest", "aether_dl.app_window"],
    noarchive=False,
    optimize=0,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="AetherDL",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(ROOT_DIR / "assets" / "icons" / "aether.ico"),
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="AetherDL",
)
