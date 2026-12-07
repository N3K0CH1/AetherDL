# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Shared BitTorrent constants, cache/store paths, process lifecycle, port picker & pooled HTTP RPC mixin."""

from __future__ import annotations

import atexit
from collections import deque
import contextlib
import ctypes
import ctypes.util
import ntpath
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse
import weakref

import httpx

from ..fs_io import (
    _WIN_CREATE_NEW_PROCESS_GROUP,
    _WIN_CREATE_NO_WINDOW,
    _WIN_LOCK_RETRY_DELAYS,
    _resolve_facade_attr,
    _safe_host_path,
    _safe_rmtree,
    _safe_which,
)
from ..platform_utils import data_home as _platform_data_home


_ORIG_PLATFORM_DATA_HOME = _platform_data_home
_ORIG_HTTPX = httpx


def _te_attr(attr_name: str, local_val: Any, orig_val: Any, source_module: Any = None) -> Any:
    return _resolve_facade_attr("aether_dl.torrent_engine", attr_name, local_val, orig_val, source_module)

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
    data_home_fn = _te_attr(
        "_platform_data_home",
        _platform_data_home,
        _ORIG_PLATFORM_DATA_HOME,
        "aether_dl.platform_utils:data_home",
    )
    tdir = _safe_host_path(data_home_fn()) / "aether-dl" / "torrents"
    tdir.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(tdir, 0o700)
        except OSError:
            pass
    return tdir


MAX_MAGNET_TORRENT_BYTES = 32 * 1024 * 1024  # 32 MiB cap matching local/HTTP .torrent imports
_ORIG_MAX_MAGNET_TORRENT_BYTES = MAX_MAGNET_TORRENT_BYTES
_MAX_TORRENT_B64_CHARS = ((MAX_MAGNET_TORRENT_BYTES + 2) // 3) * 4 + 64


def _max_magnet_torrent_bytes() -> int:
    return int(
        _te_attr(
            "MAX_MAGNET_TORRENT_BYTES",
            MAX_MAGNET_TORRENT_BYTES,
            _ORIG_MAX_MAGNET_TORRENT_BYTES,
            "aether_dl.torrents.common",
        )
    )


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
        eff_httpx = _te_attr("httpx", httpx, _ORIG_HTTPX)
        if not isinstance(eff_httpx.Client, type):
            with eff_httpx.Client(timeout=timeout, trust_env=False) as client:
                yield client
            return
        with self._lock:
            if self._closed:
                use_ephemeral = True
                client = None
            else:
                use_ephemeral = False
                if self._http_client is None or self._http_client.is_closed:
                    self._http_client = eff_httpx.Client(timeout=6.0, trust_env=False)
                client = self._http_client
                self._rpc_in_flight += 1
        if use_ephemeral:
            with eff_httpx.Client(timeout=timeout, trust_env=False) as ephemeral:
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

