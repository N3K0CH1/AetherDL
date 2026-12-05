"""Distro-agnostic helpers: XDG paths, external tool discovery, opening files/folders."""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
from pathlib import Path


def data_home() -> Path:
    return Path(os.environ.get("XDG_DATA_HOME") or (Path.home() / ".local" / "share"))


def xdg_download_dir() -> Path:
    """The user's real Downloads folder (honours localized names via user-dirs.dirs)."""
    env = os.environ.get("XDG_DOWNLOAD_DIR")
    if env:
        return Path(env)
    cfg = Path(os.environ.get("XDG_CONFIG_HOME") or (Path.home() / ".config")) / "user-dirs.dirs"
    try:
        for line in cfg.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if line.startswith("XDG_DOWNLOAD_DIR="):
                raw = shlex.split(line.split("=", 1)[1])[0]
                path = raw.replace("$HOME", str(Path.home()))
                if path and Path(path) != Path.home():
                    return Path(path)
    except (OSError, ValueError, IndexError):
        pass
    return Path.home() / "Downloads"


def find_tool(*names: str) -> str | None:
    """First available executable among alternatives (e.g. 7z/7zz/7za/7zr)."""
    for name in names:
        path = shutil.which(name)
        if path:
            return path
    return None


def find_7z() -> str | None:
    return find_tool("7z", "7zz", "7za", "7zr", "7zip")


def find_unrar() -> str | None:
    return find_tool("unrar", "unrar-free", "rar")


def has_ffmpeg() -> bool:
    return shutil.which("ffmpeg") is not None


def open_path(path: str | Path) -> bool:
    """Open a file or folder with the user's default handler on any desktop."""
    target = Path(path)
    uri = target.resolve().as_uri()
    try:
        import gi

        from gi.repository import Gio

        if Gio.AppInfo.launch_default_for_uri(uri, None):
            return True
    except Exception:  # noqa: BLE001
        pass
    for cmd in (["xdg-open", str(target)], ["gio", "open", str(target)], ["gnome-open", str(target)], ["kde-open", str(target)]):
        if shutil.which(cmd[0]):
            try:
                subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
                return True
            except OSError:
                continue
    return False
