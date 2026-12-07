# -*- mode: python ; coding: utf-8 -*-
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""PyInstaller specification for standalone Windows 10/11 AetherDL builds."""

from pathlib import Path
from PyInstaller.utils.hooks import (
    collect_all,
    collect_data_files,
    collect_submodules,
    copy_metadata,
)

ROOT_DIR = Path(SPECPATH).resolve()

bundled_datas = [
    (str(ROOT_DIR / "aether_dl" / "ui"), "aether_dl/ui"),
    (str(ROOT_DIR / "assets" / "icons"), "assets/icons"),
    (str(ROOT_DIR / "LICENSE"), "."),
    (str(ROOT_DIR / "NOTICE"), "."),
]
bundled_binaries = []

# Include optional staged Windows helper binaries (e.g. deno.exe) inside _MEIPASS/bin
staged_win_bin = ROOT_DIR / "build" / "win-bin"
if staged_win_bin.is_dir() and any(staged_win_bin.iterdir()):
    bundled_datas.append((str(staged_win_bin), "bin"))

hidden_imports = [
    "aether_dl",
    "aether_dl.main",
    "aether_dl.win_window",
    "aether_dl.bridge",
    "aether_dl.database",
    "aether_dl.downloader",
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
]

for pkg_name in ("webview", "pythonnet", "clr_loader", "yt_dlp_ejs"):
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
    "httpcore",
    "socksio",
    "beautifulsoup4",
    "lxml",
    "cryptography",
    "certifi",
    "pywebview",
    "pythonnet",
    "clr-loader",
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

a = Analysis(
    [str(ROOT_DIR / "scripts" / "pyinstaller_entry.py")],
    pathex=[str(ROOT_DIR)],
    binaries=bundled_binaries,
    datas=bundled_datas,
    hiddenimports=hidden_imports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["gi", "tkinter", "pytest"],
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
