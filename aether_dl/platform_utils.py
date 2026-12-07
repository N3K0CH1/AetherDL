# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Distro-agnostic helpers: XDG paths, external tool discovery, opening files/folders."""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

_JS_RUNTIMES_LOCK = threading.Lock()
_JS_RUNTIMES_CACHE: tuple[float, dict[str, dict[str, str]]] | None = None


def data_home() -> Path:
    """Return XDG_DATA_HOME per XDG Base Directory Spec (ignoring relative paths)."""
    raw = (os.environ.get("XDG_DATA_HOME") or "").strip()
    if raw:
        p = Path(os.path.expandvars(raw)).expanduser()
        if p.is_absolute():
            return p
    return Path.home() / ".local" / "share"


def xdg_download_dir() -> Path:
    """The user's real Downloads folder (honours localized names via user-dirs.dirs)."""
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


def find_binary(name: str) -> str | None:
    """Locate an executable on PATH or inside venv, Homebrew, Nix, Guix, ~/.local, Snap, or Flatpak prefixes."""
    if not name or os.sep in name or "/" in name:
        return None
    found = shutil.which(name)
    if found:
        return found
    extra_bins = [
        str(Path(sys.executable).parent / name),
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
    return find_tool("7z", "7zz", "7za", "7zr", "7zip")


def find_unrar() -> str | None:
    return find_tool("unrar", "unrar-free", "rar")


def has_ffmpeg() -> bool:
    return find_binary("ffmpeg") is not None


def detect_js_runtimes(force_refresh: bool = False) -> dict[str, dict[str, str]]:
    """Discover JS runtimes (deno/node/bun/quickjs) across venv, user tool managers, Homebrew, Nix & PATH."""
    global _JS_RUNTIMES_CACHE
    now = time.monotonic()
    with _JS_RUNTIMES_LOCK:
        if not force_refresh and _JS_RUNTIMES_CACHE is not None and (now - _JS_RUNTIMES_CACHE[0]) < 30.0:
            return {k: dict(v) for k, v in _JS_RUNTIMES_CACHE[1].items()}

    home = Path.home()
    bin_dirs = [
        Path(sys.executable).parent,
        Path(sys.prefix) / "bin",
        home / ".deno" / "bin",
        home / ".bun" / "bin",
        home / ".volta" / "bin",
        home / ".local" / "share" / "mise" / "shims",
        home / ".asdf" / "shims",
        home / ".local" / "share" / "fnm" / "aliases" / "default" / "bin",
        home / ".local" / "bin",
    ]
    runtimes: dict[str, dict[str, str]] = {}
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
    with _JS_RUNTIMES_LOCK:
        _JS_RUNTIMES_CACHE = (time.monotonic(), {k: dict(v) for k, v in runtimes.items()})
    return runtimes


def open_path(path: str | Path) -> bool:
    """Open an existing file or folder with the user's default handler on any desktop."""
    if not str(path).strip():
        return False
    target = Path(path)
    if not target.exists():
        return False
    uri = target.resolve().as_uri()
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
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
                if proc.poll() is None or proc.returncode == 0:
                    return True
            except OSError:
                continue
    return False


def reveal_in_folder(path: str | Path) -> bool:
    """Highlight `path` inside the user's file manager via FreeDesktop FileManager1 D-Bus, falling back to open_path."""
    if not str(path).strip():
        return False
    target = Path(path)
    if not target.exists():
        return open_path(target.parent) if target.parent.exists() else False
    uri = target.resolve().as_uri()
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
    except Exception:  # noqa: BLE001
        pass
    return open_path(target.parent if target.is_file() else target)
