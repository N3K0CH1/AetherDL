# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Browser / cookies.txt session handling for yt-dlp.

Resolves native, Flatpak and Snap browser profile folders, extracts the cookies once,
and hands yt-dlp a private Netscape ``cookiefile`` copy (so the original is never modified
and the keyring/decryption is not hit on every request).
"""

from __future__ import annotations

import copy
import errno
import hashlib
import http.cookiejar
import math
import os
import re
import sys
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

try:
    from yt_dlp.cookies import extract_cookies_from_browser
except ImportError:  # pragma: no cover
    extract_cookies_from_browser = None  # type: ignore[assignment]

_O_BINARY: int = getattr(os, "O_BINARY", 0)

_HOME = Path.home()
_CFG = Path(os.environ.get("XDG_CONFIG_HOME") or (_HOME / ".config"))
_VAR = _HOME / ".var" / "app"
_SNAP = _HOME / "snap"


def _windows_browser_roots(
    appdata: Path | None = None,
    localappdata: Path | None = None,
) -> dict[str, list[Path]]:
    """Return standard Windows (`%APPDATA%` & `%LOCALAPPDATA%`) profile roots for all supported browsers."""
    home = Path(os.environ.get("USERPROFILE") or str(Path.home()))
    roaming = appdata if appdata is not None else Path(os.environ.get("APPDATA") or (home / "AppData" / "Roaming"))
    local = localappdata if localappdata is not None else Path(os.environ.get("LOCALAPPDATA") or (home / "AppData" / "Local"))
    return {
        "firefox": [
            roaming / "Mozilla" / "Firefox",
            local / "Packages" / "Mozilla.Firefox_n80bbvh6b1yt2" / "LocalCache" / "Roaming" / "Mozilla" / "Firefox",
        ],
        "librewolf": [
            roaming / "librewolf",
            roaming / "LibreWolf",
        ],
        "waterfox": [
            roaming / "Waterfox",
        ],
        "chrome": [
            local / "Google" / "Chrome" / "User Data",
        ],
        "chromium": [
            local / "Chromium" / "User Data",
        ],
        "brave": [
            local / "BraveSoftware" / "Brave-Browser" / "User Data",
        ],
        "edge": [
            local / "Microsoft" / "Edge" / "User Data",
        ],
        "vivaldi": [
            local / "Vivaldi" / "User Data",
        ],
        "opera": [
            roaming / "Opera Software" / "Opera Stable",
            roaming / "Opera Software" / "Opera GX Stable",
            local / "Opera Software" / "Opera Stable",
        ],
    }


def _linux_browser_roots(
    home: Path | None = None,
    xdg_config_home: Path | None = None,
) -> dict[str, list[Path]]:
    """Return standard Linux/Flatpak/Snap profile roots honoring current `HOME` & `XDG_CONFIG_HOME`."""
    h = home if home is not None else Path.home()
    cfg_raw = (os.environ.get("XDG_CONFIG_HOME") or "").strip()
    cfg = xdg_config_home if xdg_config_home is not None else (Path(cfg_raw) if cfg_raw else (h / ".config"))
    var = h / ".var" / "app"
    snap = h / "snap"
    return {
        "firefox": [
            cfg / "mozilla" / "firefox",  # Firefox 147+
            var / "org.mozilla.firefox" / "config" / "mozilla" / "firefox",
            h / ".mozilla" / "firefox",
            var / "org.mozilla.firefox" / ".mozilla" / "firefox",
            snap / "firefox" / "common" / ".mozilla" / "firefox",
        ],
        "librewolf": [
            cfg / "librewolf" / "librewolf",
            var / "io.gitlab.librewolf-community" / "config" / "librewolf" / "librewolf",
            h / ".librewolf",
            var / "io.gitlab.librewolf-community" / ".librewolf",
        ],
        "waterfox": [
            h / ".waterfox",
            var / "net.waterfox.waterfox" / ".waterfox",
        ],
        "chrome": [
            cfg / "google-chrome",
            var / "com.google.Chrome" / "config" / "google-chrome",
            var / "com.google.ChromeDev" / "config" / "google-chrome-unstable",
        ],
        "chromium": [
            cfg / "chromium",
            var / "org.chromium.Chromium" / "config" / "chromium",
            var / "io.github.ungoogled_software.ungoogled_chromium" / "config" / "chromium",
            snap / "chromium" / "common" / "chromium",
        ],
        "brave": [
            cfg / "BraveSoftware" / "Brave-Browser",
            var / "com.brave.Browser" / "config" / "BraveSoftware" / "Brave-Browser",
        ],
        "edge": [
            cfg / "microsoft-edge",
            var / "com.microsoft.Edge" / "config" / "microsoft-edge",
        ],
        "vivaldi": [
            cfg / "vivaldi",
            var / "com.vivaldi.Vivaldi" / "config" / "vivaldi",
        ],
        "opera": [
            cfg / "opera",
            var / "com.opera.Opera" / "config" / "opera",
        ],
    }


_LINUX_BROWSER_ROOTS: dict[str, list[Path]] = _linux_browser_roots(_HOME, _CFG)

_BROWSER_META: tuple[tuple[str, str, str], ...] = (
    ("firefox", "firefox", "Firefox"),
    ("librewolf", "firefox", "LibreWolf"),
    ("waterfox", "firefox", "Waterfox"),
    ("chrome", "chrome", "Google Chrome"),
    ("chromium", "chromium", "Chromium"),
    ("brave", "brave", "Brave"),
    ("edge", "edge", "Microsoft Edge"),
    ("vivaldi", "vivaldi", "Vivaldi"),
    ("opera", "opera", "Opera"),
)

_INIT_WIN_ROOTS = _windows_browser_roots() if sys.platform == "win32" else {}

# key -> (yt-dlp browser name, label, candidate profile roots)
BROWSERS: dict[str, tuple[str, str, list[Path]]] = {
    key: (
        ytdlp_name,
        label,
        [*_INIT_WIN_ROOTS.get(key, []), *_LINUX_BROWSER_ROOTS[key]],
    )
    for key, ytdlp_name, label in _BROWSER_META
}
_DEFAULT_ROOT_REFS: dict[str, list[Path]] = {k: v[2] for k, v in BROWSERS.items()}

CACHE_TTL_SECONDS = 120
FAILED_CACHE_TTL_SECONDS = 60


@dataclass
class CookieResult:
    ok: bool
    path: str | None = None
    count: int = 0
    message: str = ""
    source: str = ""


_lock = threading.Lock()
_capture_lock = threading.Lock()
_cache: dict[tuple[str, str], tuple[float, float, CookieResult]] = {}
_inflight_locks: dict[tuple[str, str], threading.Lock] = {}
_PROFILE_CACHE_TTL = 5.0
_profile_cache: dict[str, tuple[float, tuple[str, ...], list[tuple[Path, float]]]] = {}
_parsed_cookie_cache: dict[str, tuple[int, int, int, tuple[http.cookiejar.Cookie, ...]]] = {}


def _cache_dir() -> Path:
    if sys.platform == "win32":
        local_raw = (os.environ.get("LOCALAPPDATA") or "").strip()
        root = Path(local_raw) if local_raw else (Path.home() / "AppData" / "Local")
        base = root / "aether-dl" / "cache"
    else:
        base = Path((os.environ.get("XDG_CACHE_HOME") or "").strip() or (Path.home() / ".cache")) / "aether-dl"
    base.mkdir(parents=True, exist_ok=True)
    try:
        base.chmod(0o700)
    except OSError:
        pass
    return base


def _is_cookie_lock_error(exc_or_msg: BaseException | str) -> bool:
    """Detect Windows exclusive file locks (`WinError 32`/`33`/`5`), `PermissionError`, or SQLite lock messages."""
    if isinstance(exc_or_msg, BaseException):
        if isinstance(exc_or_msg, PermissionError):
            return True
        if getattr(exc_or_msg, "winerror", None) in (5, 32, 33):
            return True
        if getattr(exc_or_msg, "errno", None) in (errno.EACCES, errno.EPERM, errno.EBUSY):
            return True
        text = f"{type(exc_or_msg).__name__}: {exc_or_msg}".lower()
    else:
        text = str(exc_or_msg or "").lower()
    return any(
        needle in text
        for needle in (
            "winerror 32",
            "winerror 33",
            "winerror 5",
            "used by another process",
            "sharing violation",
            "lock violation",
            "could not copy",
            "database is locked",
            "unable to open database",
            "permissionerror",
            "permission denied",
            "access is denied",
            "locked",
        )
    )


def _replace_with_win_retry(src: Path, dst: Path) -> None:
    """Atomically replace `dst` with `src`, retrying brief Windows sharing violations from concurrent readers."""
    for attempt in range(4):
        try:
            os.replace(src, dst)
            return
        except OSError as exc:
            if attempt < 3 and _is_cookie_lock_error(exc):
                time.sleep(0.015 * (attempt + 1))
                continue
            raise


def _atomic_write_private(dest: Path, text: str) -> None:
    """Atomically write sensitive cookie data with 0600 permissions before rename."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.parent / f".{dest.name}.{uuid.uuid4().hex[:8]}.tmp"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _O_BINARY, 0o600)
    try:
        with os.fdopen(fd, "wb") as fp:
            fp.write(text.encode("utf-8"))
        _replace_with_win_retry(tmp, dest)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _cookie_db_mtime(root: Path) -> float:
    newest = 0.0
    for name in ("Cookies", "cookies.sqlite"):
        candidates = [root / name]
        try:
            candidates.extend(root.glob(f"*/{name}"))
            candidates.extend(root.glob(f"*/*/{name}"))
        except OSError:
            pass
        for p in candidates:
            try:
                if p.is_file():
                    newest = max(newest, p.stat().st_mtime)
            except OSError:
                continue
    return newest


def _candidate_roots_for_browser(key: str, entry: tuple[str, str, list[Path]]) -> list[Path]:
    """Return candidate profile roots for `key` (honouring test overrides of `BROWSERS[key]` and runtime env)."""
    roots = entry[2]
    if roots is not _DEFAULT_ROOT_REFS.get(key):
        return list(roots)
    linux_roots = _linux_browser_roots().get(key, [])
    if sys.platform == "win32":
        win_roots = _windows_browser_roots().get(key, [])
        combined: list[Path] = []
        seen: set[Path] = set()
        for r in [*win_roots, *linux_roots]:
            if r not in seen:
                seen.add(r)
                combined.append(r)
        return combined
    return linux_roots


def _detect_profiles_with_mtime(key: str, *, force: bool = False) -> list[tuple[Path, float]]:
    entry = BROWSERS.get(key)
    if not entry:
        return []
    env_sig = (
        sys.platform,
        os.environ.get("HOME", ""),
        os.environ.get("XDG_CONFIG_HOME", ""),
        os.environ.get("APPDATA", ""),
        os.environ.get("LOCALAPPDATA", ""),
        os.environ.get("USERPROFILE", ""),
    )
    now = time.monotonic()
    if not force and entry[2] is _DEFAULT_ROOT_REFS.get(key):
        with _lock:
            cached = _profile_cache.get(key)
            if cached is not None and cached[1] == env_sig and (now - cached[0]) < _PROFILE_CACHE_TTL:
                return list(cached[2])
    cand_roots = _candidate_roots_for_browser(key, entry)
    found = [(root, _cookie_db_mtime(root)) for root in cand_roots if root.is_dir()]
    found = [f for f in found if f[1] > 0]
    found.sort(key=lambda f: f[1], reverse=True)
    if entry[2] is _DEFAULT_ROOT_REFS.get(key):
        with _lock:
            _profile_cache[key] = (time.monotonic(), env_sig, list(found))
    return found


def detect_profiles(key: str) -> list[Path]:
    """Existing profile roots for a browser, most recently used first."""
    return [f[0] for f in _detect_profiles_with_mtime(key)]


def installed_browsers() -> list[dict[str, str]]:
    return [
        {"id": key, "label": label, "profile": str(profiles[0])}
        for key, (_n, label, _r) in BROWSERS.items()
        if (profiles := detect_profiles(key))
    ]


def _count_netscape(path: Path) -> int:
    count = 0
    try:
        for raw_line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw_line.rstrip("\r\n")
            if line.startswith("#HttpOnly_"):
                line = line[len("#HttpOnly_") :]
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "$")):
                continue
            parts = line.split("\t", 6)
            if len(parts) >= 6 and parts[0].strip() and parts[5].strip():
                count += 1
    except OSError:
        return 0
    return count


def _sanitize_netscape_file(path: Path) -> None:
    """Ensure Netscape cookies.txt lines never contain >7 tab-separated fields (extra tabs in value)."""
    try:
        raw_lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return
    cleaned: list[str] = []
    changed = False
    for line in raw_lines:
        prefix = ""
        body = line
        if body.startswith("#HttpOnly_"):
            prefix = "#HttpOnly_"
            body = body[len("#HttpOnly_") :]
        stripped = body.strip()
        if not stripped or stripped.startswith(("#", "$")):
            cleaned.append(line)
            continue
        parts = body.split("\t", 6)
        if len(parts) == 7 and "\t" in parts[6]:
            parts[6] = parts[6].replace("\t", " ")
            cleaned.append(prefix + "\t".join(parts))
            changed = True
        else:
            cleaned.append(line)
    if changed:
        try:
            _atomic_write_private(path, "\n".join(cleaned) + "\n")
        except OSError:
            pass


def _strict_cookie_policy() -> http.cookiejar.DefaultCookiePolicy:
    return http.cookiejar.DefaultCookiePolicy(
        strict_ns_domain=http.cookiejar.DefaultCookiePolicy.DomainStrictNonDomain
    )


def _parse_netscape_cookie_jar(path: Path) -> http.cookiejar.CookieJar | None:
    """Resilient Netscape cookies.txt parser that handles >7 columns, #HttpOnly_, and mismatched domain flags."""
    try:
        raw_text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    jar = http.cookiejar.CookieJar(policy=_strict_cookie_policy())
    loaded = 0
    for raw_line in raw_text.splitlines():
        line = raw_line.rstrip("\r\n")
        rest: dict[str, str] = {}
        if line.startswith("#HttpOnly_"):
            rest["HttpOnly"] = ""
            line = line[len("#HttpOnly_") :]
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "$")):
            continue
        parts = line.split("\t", 6)
        if len(parts) < 6:
            continue
        if len(parts) == 6:
            parts.append("")
        domain, domain_specified_raw, path_val, secure_raw, expires_raw, name, value = parts
        value = value.replace("\t", " ").replace("\r", "").replace("\n", "")
        secure = secure_raw.strip().upper() == "TRUE"
        domain_specified = domain_specified_raw.strip().upper() == "TRUE"
        initial_dot = domain.startswith(".")
        exp_clean = expires_raw.strip()
        expires: int | None
        discard = False
        if not exp_clean or exp_clean == "0":
            expires = None
            discard = True
        else:
            try:
                exp_int = int(float(exp_clean))
                if exp_int <= 0:
                    expires = None
                    discard = True
                else:
                    expires = exp_int
            except (ValueError, OverflowError):
                # Malformed / non-finite ("inf", "1e500", "nan") expiry: keep as session cookie, never abort parsing
                expires = None
                discard = True
        c_name: str = name
        c_value: str | None = value
        if c_name == "":
            c_name = value
            c_value = None
        cookie = http.cookiejar.Cookie(
            0,
            c_name,
            c_value,
            None,
            False,
            domain,
            domain_specified,
            initial_dot,
            path_val or "/",
            False,
            secure,
            expires,
            discard,
            None,
            None,
            rest,
        )
        jar.set_cookie(cookie)
        loaded += 1
    return jar if loaded > 0 else None


_MAX_COOKIE_FILE_BYTES = 16 * 1024 * 1024  # 16 MiB


def _from_file(custom_file: str) -> CookieResult:
    try:
        src = Path(custom_file).expanduser() if custom_file else None
        if not src or not src.is_file():
            return CookieResult(False, message="cookies.txt not found. Pick a valid Netscape-format cookies file.", source="file")
        st_size = src.stat().st_size
        if st_size > _MAX_COOKIE_FILE_BYTES:
            return CookieResult(
                False,
                message="cookies.txt exceeds the 16 MB size limit. Export a smaller Netscape cookies.txt file.",
                source="file",
            )
    except OSError as exc:
        return CookieResult(False, message=f"Couldn't access cookies.txt: {exc}", source="file")
    count = _count_netscape(src)
    if count == 0:
        try:
            _ = src.read_bytes()[:16]
        except OSError as exc:
            return CookieResult(
                False,
                message=f"Couldn't read {src.name}: {exc}. Ensure no other program holds an exclusive lock on it.",
                source="file",
            )
        return CookieResult(False, message="That file contains no cookies. Export it in Netscape cookies.txt format.", source="file")
    try:
        file_sig = hashlib.sha256(str(src.resolve()).encode("utf-8", "ignore")).hexdigest()[:12]
    except OSError:
        file_sig = hashlib.sha256(str(src).encode("utf-8", "ignore")).hexdigest()[:12]
    try:
        raw_txt = src.read_text(encoding="utf-8", errors="replace")
        dest = _cache_dir() / f"cookies-file-{file_sig}.txt"
        _atomic_write_private(dest, raw_txt)
        _sanitize_netscape_file(dest)
    except OSError as exc:
        return CookieResult(
            False,
            message=f"Couldn't stage {src.name}: {exc}",
            source="file",
        )
    with _lock:
        _parsed_cookie_cache.pop(str(dest), None)
    return CookieResult(True, str(dest), count, f"Loaded {count} cookies from {src.name}", "cookies.txt")


def _from_browser(key: str) -> CookieResult:
    if extract_cookies_from_browser is None:
        return CookieResult(False, message="yt-dlp is not installed.", source=key)
    ytdlp_name, label, _roots = BROWSERS[key]
    profiles = detect_profiles(key)
    if not profiles:
        return CookieResult(
            False,
            message=f"No {label} profile with cookies found. Open {label} and sign in once, or use a cookies.txt file instead.",
            source=label,
        )
    last_err = ""
    last_exc: BaseException | None = None
    for root in profiles:
        tmp_dest: Path | None = None
        try:
            jar = extract_cookies_from_browser(ytdlp_name, str(root))
            count = len(list(jar))
            if count == 0:
                last_err = "profile contains no cookies"
                continue
            dest = _cache_dir() / f"cookies-{key}.txt"
            tmp_dest = dest.parent / f".{dest.name}.{uuid.uuid4().hex[:8]}.tmp"
            # Pre-create with 0o600 permissions before writing cookies
            fd = os.open(str(tmp_dest), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _O_BINARY, 0o600)
            os.close(fd)
            jar.save(str(tmp_dest), ignore_discard=True, ignore_expires=True)
            try:
                os.chmod(tmp_dest, 0o600)
            except OSError:
                pass
            _sanitize_netscape_file(tmp_dest)
            _replace_with_win_retry(tmp_dest, dest)
            tmp_dest = None
            with _lock:
                _parsed_cookie_cache.pop(str(dest), None)
            return CookieResult(True, str(dest), count, f"Loaded {count} cookies from {label}", label)
        except Exception as exc:  # noqa: BLE001 - surface any decryption/DB/WinError 32 lock error cleanly
            if tmp_dest is not None:
                try:
                    tmp_dest.unlink(missing_ok=True)
                except OSError:
                    pass
            last_exc = exc
            last_err = str(exc) or type(exc).__name__
    hint = ""
    low_err = last_err.lower()
    is_locked = (last_exc is not None and _is_cookie_lock_error(last_exc)) or _is_cookie_lock_error(last_err)
    if sys.platform == "win32" and (
        is_locked or any(k in low_err for k in ("dpapi", "app-bound", "could not copy", "decrypt", "locked", "permission"))
    ):
        hint = " Close the browser completely and retry, or use In-App Capture / a cookies.txt file."
    elif "keyring" in low_err or "decrypt" in low_err or "secret" in low_err:
        hint = " The browser's cookie encryption key couldn't be read (unlock your keyring/KWallet), or use a cookies.txt file."
    elif is_locked or "locked" in low_err:
        hint = " Close the browser and try again."
    return CookieResult(False, message=f"Couldn't read {label} cookies: {last_err}.{hint}", source=label)


def _prune_stale_cookie_files(
    *,
    keep: int = 16,
    max_age_seconds: float = 86400.0,
    exclude: Path | None = None,
    cache_dir: Path | None = None,
) -> None:
    """Prune stale `cookies-file-*.txt` snapshots in cache_dir (drop >24h old and keep at most newest 16)."""
    try:
        base_dir = cache_dir if cache_dir is not None else _cache_dir()
        candidates = list(base_dir.glob("cookies-file-*.txt"))
    except OSError:
        return
    if not candidates:
        return
    cutoff = time.time() - max_age_seconds
    dated: list[tuple[float, Path]] = []
    removed: list[Path] = []
    has_excluded = False
    for p in candidates:
        if exclude is not None and p == exclude:
            has_excluded = True
            continue
        try:
            if not p.is_file():
                continue
            mtime = p.stat().st_mtime
        except OSError:
            continue
        if mtime < cutoff:
            try:
                p.unlink(missing_ok=True)
                removed.append(p)
            except OSError:
                pass
        else:
            dated.append((mtime, p))
    max_others = max(0, keep - (1 if has_excluded else 0))
    if len(dated) > max_others:
        dated.sort(key=lambda item: item[0], reverse=True)
        for _mtime, old_p in dated[max_others:]:
            try:
                old_p.unlink(missing_ok=True)
                removed.append(old_p)
            except OSError:
                pass
    if removed:
        with _lock:
            for rem in removed:
                _parsed_cookie_cache.pop(str(rem), None)


def _cache_hit_valid(hit: tuple[float, float, CookieResult] | None, mtime: float) -> CookieResult | None:
    if not hit or hit[1] != mtime:
        return None
    age = time.time() - hit[0]
    if hit[2].ok and age < CACHE_TTL_SECONDS:
        if hit[2].path and Path(hit[2].path).exists():
            return hit[2]
    elif not hit[2].ok and age < FAILED_CACHE_TTL_SECONDS:
        return hit[2]
    return None


def prepare(source: str, custom_file: str = "", force: bool = False) -> CookieResult:
    """Return a ready-to-use cookie file for the chosen source (cached briefly, single-flight per source)."""
    if source in ("", "none"):
        return CookieResult(True, None, 0, "Cookies disabled", "none")
    if source != "file" and source not in BROWSERS:
        return CookieResult(False, message=f"Unknown cookie source: {source}", source=source)

    sig = custom_file if source == "file" else ""
    key = (source, sig)
    def _current_mtime(*, force_scan: bool = False) -> float:
        if source == "file" and custom_file:
            try:
                return Path(custom_file).expanduser().stat().st_mtime
            except OSError:
                return 0.0
        if source in BROWSERS:
            try:
                profs = _detect_profiles_with_mtime(source, force=force_scan)
                if profs:
                    return profs[0][1]
            except OSError:
                return 0.0
        return 0.0

    mtime = _current_mtime(force_scan=force)
    with _lock:
        if not force:
            cached = _cache_hit_valid(_cache.get(key), mtime)
            if cached is not None:
                return cached
        key_lock = _inflight_locks.get(key)
        if key_lock is None:
            key_lock = threading.Lock()
            _inflight_locks[key] = key_lock

    # Single-flight extraction per (source, sig) so concurrent batch workers never stampede the keyring/DB
    with key_lock:
        fresh_mtime = _current_mtime(force_scan=force)
        if not force:
            with _lock:
                cached = _cache_hit_valid(_cache.get(key), fresh_mtime)
                if cached is not None:
                    return cached
        try:
            result = _from_file(custom_file) if source == "file" else _from_browser(source)
        except Exception as exc:  # noqa: BLE001 - never let unexpected OS/lock errors crash downloads
            lbl = "cookies.txt" if source == "file" else BROWSERS[source][1]
            result = CookieResult(False, message=f"Couldn't read {lbl} cookies: {exc}", source=lbl)

        if not force and not result.ok and source in BROWSERS and _is_cookie_lock_error(result.message):
            try:
                snap = _cache_dir() / f"cookies-{source}.txt"
                if snap.is_file() and (time.time() - snap.stat().st_mtime) < 86400:
                    snap_count = _count_netscape(snap)
                    if snap_count > 0:
                        lbl = BROWSERS[source][1]
                        result = CookieResult(
                            True,
                            str(snap),
                            snap_count,
                            f"Loaded {snap_count} cached cookies from {lbl} (browser database currently locked)",
                            lbl,
                        )
            except OSError:
                pass

        with _lock:
            _cache[key] = (time.time(), fresh_mtime, result)
        excl_p = Path(result.path) if (result.ok and result.path and source == "file") else None
        _prune_stale_cookie_files(exclude=excl_p, cache_dir=excl_p.parent if excl_p is not None else None)
        return result


def ydl_cookie_opts(source: str, custom_file: str = "") -> dict[str, str]:
    """yt-dlp options with an isolated per-call cookiefile copy (including in-app capture cookies)."""
    try:
        res = prepare(source, custom_file)
    except Exception:  # noqa: BLE001
        res = CookieResult(False, source=source)
    try:
        cap_path = _capture_cookies_path()
    except OSError:
        return {"cookiefile": res.path} if (res.ok and res.path) else {}
    primary_lines: list[str] = []
    if res.ok and res.path:
        try:
            p = Path(res.path)
            if p.exists():
                for ln in p.read_text(encoding="utf-8", errors="replace").splitlines():
                    if ln.strip() and (not ln.startswith("#") or ln.startswith("#HttpOnly_")):
                        primary_lines.append(ln)
        except OSError:
            primary_lines = []

    cap_lines: list[str] = []
    with _capture_lock:
        try:
            if cap_path.exists() and cap_path.stat().st_size > 32:
                for ln in cap_path.read_text(encoding="utf-8", errors="replace").splitlines():
                    if ln.strip() and (not ln.startswith("#") or ln.startswith("#HttpOnly_")):
                        cap_lines.append(ln)
        except OSError:
            cap_lines = []

    has_primary = bool(primary_lines)
    has_cap = bool(cap_lines)
    if not has_primary and not has_cap:
        return {}
    try:
        runs_dir = _cache_dir() / "runs"
        runs_dir.mkdir(parents=True, exist_ok=True)
    except OSError:
        return {"cookiefile": res.path} if (has_primary and res.path) else {}
    try:
        runs_dir.chmod(0o700)
    except OSError:
        pass
    # Use content-addressed immutable snapshots and a 24h prune window (touching mtime on reuse)
    # so long-running (>1h) yt-dlp/livestream downloads never lose their cookiefile underneath them.
    lines: list[str] = ["# Netscape HTTP Cookie File", *primary_lines, *cap_lines]
    payload_text = "\n".join(lines) + "\n"
    content_sig = hashlib.sha256(payload_text.encode("utf-8", errors="ignore")).hexdigest()[:16]
    run_prefix = "ck-cap" if has_cap else "ck-src"
    safe_source = re.sub(r"[^a-z0-9_-]+", "_", (source or "none").lower()) or "none"
    copy_path = runs_dir / f"{run_prefix}-{safe_source}-{content_sig}.txt"
    if copy_path.parent != runs_dir or copy_path.resolve().parent != runs_dir.resolve():
        return {"cookiefile": res.path} if (has_primary and res.path) else {}
    cutoff = time.time() - 86400
    try:
        run_entries = list(runs_dir.iterdir())
    except OSError:
        run_entries = []
    for old in run_entries:
        if old == copy_path:
            continue
        try:
            if old.is_file() and old.stat().st_mtime < cutoff:
                old.unlink(missing_ok=True)
        except OSError:
            continue

    def _write_or_touch() -> dict[str, str]:
        if copy_path.is_file():
            try:
                os.utime(copy_path, None)
            except OSError:
                pass
        else:
            _atomic_write_private(copy_path, payload_text)
        return {"cookiefile": str(copy_path)}

    try:
        if has_cap:
            with _capture_lock:
                if not cap_path.exists():
                    return {"cookiefile": res.path} if (has_primary and res.path) else {}
                return _write_or_touch()
        return _write_or_touch()
    except OSError:
        return {"cookiefile": res.path} if (has_primary and res.path) else {}


def _capture_cookies_path() -> Path:
    return _cache_dir() / "capture-cookies.txt"


def save_capture_cookies(cookies: list[dict[str, Any]]) -> None:
    """Persist cookies exported from AetherDL's in-app capture session in Netscape format."""
    if not cookies:
        return
    path = _capture_cookies_path()
    now_ts = int(time.time())
    with _capture_lock:
        merged: dict[tuple[str, str, str], tuple[str, bool, str, bool, int, str, str]] = {}
        if path.exists():
            existing = _parse_netscape_cookie_jar(path)
            if existing is not None:
                for ck in existing:
                    exp_existing = int(ck.expires or 0)
                    if exp_existing > 0 and exp_existing < now_ts:
                        continue
                    is_http_only = bool(ck.has_nonstandard_attr("HttpOnly"))
                    merged[(ck.domain, ck.path or "/", ck.name)] = (
                        ck.domain,
                        bool(ck.domain_specified or ck.domain.startswith(".")),
                        ck.path or "/",
                        bool(ck.secure),
                        exp_existing,
                        ck.name,
                        str(ck.value or ""),
                    ) if not is_http_only else (
                        f"#HttpOnly_{ck.domain}",
                        bool(ck.domain_specified or ck.domain.startswith(".")),
                        ck.path or "/",
                        bool(ck.secure),
                        exp_existing,
                        ck.name,
                        str(ck.value or ""),
                    )
        for item in cookies:
            raw_domain = str(item.get("domain") or "").strip()
            raw_name = str(item.get("name") or "").strip()
            if not raw_domain or not raw_name:
                continue
            if any(ch in raw_domain for ch in ("\t", "\r", "\n")) or any(ch in raw_name for ch in ("\t", "\r", "\n")):
                continue
            domain = raw_domain
            name = raw_name
            path_val = (
                str(item.get("path") or "/")
                .replace("\t", "")
                .replace("\r", "")
                .replace("\n", "")
                .strip()
                or "/"
            )
            val = str(item.get("value") or "").replace("\t", " ").replace("\r", "").replace("\n", "")
            secure = bool(item.get("secure"))
            http_only = bool(item.get("http_only"))
            try:
                exp_f = float(item.get("expires") or 0)
                expires = max(0, int(exp_f)) if math.isfinite(exp_f) else 0
            except (TypeError, ValueError, OverflowError):
                expires = 0
            if expires > 0 and expires < now_ts:
                merged.pop((domain, path_val, name), None)
                continue
            dom_flag = domain.startswith(".")
            dom_out = f"#HttpOnly_{domain}" if http_only else domain
            merged[(domain, path_val, name)] = (dom_out, dom_flag, path_val, secure, expires, name, val)

        lines = ["# Netscape HTTP Cookie File"]
        for dom_out, dom_flag, path_val, secure, expires, name, val in merged.values():
            lines.append(
                "\t".join([
                    dom_out,
                    "TRUE" if dom_flag else "FALSE",
                    path_val,
                    "TRUE" if secure else "FALSE",
                    str(expires),
                    name,
                    val,
                ])
            )
        _atomic_write_private(path, "\n".join(lines) + "\n")
    with _lock:
        _parsed_cookie_cache.pop(str(path), None)
    _prune_stale_cookie_files(cache_dir=path.parent)


def clear_capture_cookies() -> None:
    """Remove stored in-app capture cookies and temporary run copies when clearing session data."""
    cap_p = _capture_cookies_path()
    with _capture_lock:
        try:
            cap_p.unlink(missing_ok=True)
        except OSError:
            pass
        runs_dir = _cache_dir() / "runs"
        if runs_dir.is_dir():
            try:
                for p in runs_dir.glob("ck-cap-*.txt"):
                    p.unlink(missing_ok=True)
            except OSError:
                pass
    with _lock:
        _parsed_cookie_cache.pop(str(cap_p), None)


def _cached_parsed_cookies(path: Path) -> tuple[http.cookiejar.Cookie, ...]:
    """Parse a Netscape cookie file once per (ino, mtime_ns, size) and return immutable Cookie templates."""
    try:
        st = path.stat()
    except OSError:
        return ()
    key = str(path)
    ino = st.st_ino
    mtime_ns = st.st_mtime_ns
    size = st.st_size
    with _lock:
        hit = _parsed_cookie_cache.get(key)
        if hit is not None and hit[0] == ino and hit[1] == mtime_ns and hit[2] == size:
            return hit[3]
    parsed = _parse_netscape_cookie_jar(path)
    cookies = tuple(parsed) if parsed is not None else ()
    with _lock:
        if len(_parsed_cookie_cache) >= 16:
            _parsed_cookie_cache.pop(next(iter(_parsed_cookie_cache)))
        _parsed_cookie_cache[key] = (ino, mtime_ns, size, cookies)
    return cookies


def load_capture_cookie_jar() -> httpx.Cookies:
    """Load ONLY persisted in-app capture cookies into an `httpx.Cookies` jar (skipping desktop browser extraction)."""
    cookies = httpx.Cookies(http.cookiejar.CookieJar(policy=_strict_cookie_policy()))
    try:
        cap_path = _capture_cookies_path()
    except OSError:
        return cookies
    with _capture_lock:
        cap_cookies = _cached_parsed_cookies(cap_path) if cap_path.exists() else ()
    for ck in cap_cookies:
        cookies.jar.set_cookie(copy.deepcopy(ck))
    return cookies


def load_cookie_jar(source: str, custom_file: str = "") -> http.cookiejar.CookieJar | None:
    """Load browser/cookies.txt cookies merged with persisted in-app capture cookies."""
    primary_cookies: tuple[http.cookiejar.Cookie, ...] = ()
    if source and source != "none":
        try:
            res = prepare(source, custom_file)
        except Exception:  # noqa: BLE001
            res = CookieResult(False, source=source)
        if res.ok and res.path:
            primary_cookies = _cached_parsed_cookies(Path(res.path))

    try:
        cap_path = _capture_cookies_path()
    except OSError:
        cap_path = None
    with _capture_lock:
        cap_cookies = _cached_parsed_cookies(cap_path) if (cap_path is not None and cap_path.exists()) else ()

    if not primary_cookies and not cap_cookies:
        return None
    jar = http.cookiejar.CookieJar(policy=_strict_cookie_policy())
    for ck in primary_cookies:
        jar.set_cookie(copy.deepcopy(ck))
    for ck in cap_cookies:
        jar.set_cookie(copy.deepcopy(ck))
    return jar
