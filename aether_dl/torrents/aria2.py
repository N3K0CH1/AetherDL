# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Loopback-only `aria2c` JSON-RPC BitTorrent backend."""

from __future__ import annotations

import base64
import os
import re
import secrets
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from ..fs_io import _safe_unlink
from .bencode import (
    _enrich_magnet_trackers,
    _is_raw_torrent_private,
    _looks_like_private_magnet,
    _normalize_infohash_hex,
    inject_trackers_into_torrent,
    parse_magnet_url,
    save_torrent_bytes_to_disk,
)
from .common import (
    DEFAULT_DHT_ENTRY_POINT,
    DEFAULT_PUBLIC_TRACKERS,
    _PooledHttpRpcMixin,
    _max_magnet_torrent_bytes,
    _normalize_daemon_save_dir,
    _popen_daemon_kwargs,
    _read_bounded_torrent_bytes,
    _register_daemon_atexit,
    _safe_host_path,
    _safe_rmtree,
    _supports_extent_falloc,
    _terminate_daemon_proc,
)
from .hooks import (
    _dht_file_path,
    _ensure_aria2_dht_bootstrapped,
    _find_binary,
    _free_port,
)


def _per_download_file_allocation(save_dir: str) -> str:
    """Per-download aria2 `file-allocation`: never override the global Windows `none` (NTFS VDL zero-fill stalls)."""
    if sys.platform == "win32":
        return "none"
    return "falloc" if _supports_extent_falloc(save_dir) else "trunc"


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
        self._tmp_dir = ""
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
        already_running = False
        need_dht_bootstrap: Path | None = None
        with self._lock:
            if self._closed:
                raise RuntimeError("aria2c RPC daemon is shutting down")
            if self._proc is not None and self._proc.poll() is None:
                already_running = True
            elif enable_dht:
                need_dht_bootstrap = _dht_file_path()
        if need_dht_bootstrap is not None:
            _ensure_aria2_dht_bootstrapped(need_dht_bootstrap)
        with self._lock:
            if self._closed:
                raise RuntimeError("aria2c RPC daemon is shutting down")
            if self._proc is not None and self._proc.poll() is None:
                already_running = True
            else:
                already_running = False
                aria2_bin = _find_binary("aria2c")
                if not aria2_bin:
                    raise RuntimeError(
                        "aria2c is not installed. Install aria2 with your package manager to download torrents."
                    )
                self._port = _free_port()
                self._secret = secrets.token_hex(16)
                self._rpc_url = f"http://127.0.0.1:{self._port}/jsonrpc"
                if self._tmp_dir:
                    _safe_rmtree(self._tmp_dir)
                self._tmp_dir = tempfile.mkdtemp(prefix="aether-aria2-")
                conf_path = _safe_host_path(self._tmp_dir) / "aria2.conf"
                conf_bytes = f"rpc-secret={self._secret}\n".encode("utf-8")
                if os.name != "nt":
                    c_fd = os.open(os.fspath(conf_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                    try:
                        os.write(c_fd, conf_bytes)
                    finally:
                        os.close(c_fd)
                    try:
                        os.chmod(conf_path, 0o600)
                    except OSError:
                        pass
                else:
                    conf_path.write_bytes(conf_bytes)
                ul_str = f"{int(ul_limit_kbps)}K" if ul_limit_kbps > 0 else "0"
                dl_str = f"{int(dl_limit_kbps)}K" if dl_limit_kbps > 0 else "0"
                dht_str = "true" if enable_dht else "false"
                peers_n = max(10, min(500, int(max_peers)))
                lport = max(1024, min(65535, int(listen_port)))
                port_range = f"{lport}-{min(65535, lport + 10)}"
                # On Windows NTFS, `trunc` triggers synchronous VDL zero-fill stalls; use `none` there and `trunc` elsewhere.
                alloc_mode = "none" if sys.platform == "win32" else "trunc"

                cmd = [
                    aria2_bin,
                    f"--conf-path={_normalize_daemon_save_dir(conf_path)}",
                    "--enable-rpc=true",
                    f"--rpc-listen-port={self._port}",
                    "--rpc-listen-all=false",
                    "--quiet=true",
                    "--async-dns=true",
                    f"--file-allocation={alloc_mode}",
                    "--disk-cache=128M",
                    "--split=16",
                    "--max-connection-per-server=16",
                    "--min-split-size=4M",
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
                if sys.platform == "win32":
                    cmd.append("--socket-recv-buffer-size=2M")
                if enable_dht:
                    dht_path = need_dht_bootstrap or _dht_file_path()
                    cmd.append(f"--dht-entry-point={DEFAULT_DHT_ENTRY_POINT}")
                    cmd.append(f"--dht-file-path={_normalize_daemon_save_dir(dht_path)}")
                    cmd.append("--dht-message-timeout=2")
                if sequential:
                    cmd.append("--bt-prioritize-piece=head=5M,tail=2M")

                try:
                    self._proc = subprocess.Popen(
                        cmd,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        **_popen_daemon_kwargs(),
                    )
                except Exception:
                    if self._tmp_dir:
                        _safe_rmtree(self._tmp_dir)
                        self._tmp_dir = ""
                    raise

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
            "file-allocation": _per_download_file_allocation(norm_save_dir),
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
            "file-allocation": _per_download_file_allocation(norm_save_dir),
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
        if Path(first_path).name.startswith("[METADATA]"):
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
                    raw_meta = _read_bounded_torrent_bytes(mf, _max_magnet_torrent_bytes())
                    if raw_meta and not _is_raw_torrent_private(raw_meta):
                        save_torrent_bytes_to_disk(raw_meta, mf.stem, overwrite=False)
            except (OSError, ValueError):
                pass
            try:
                _safe_unlink(mf)
            except OSError:
                pass
        if delete_files:
            candidate_dirs: set[Path] = set()
            roots = [d.resolve() for d in save_dirs if d.exists()]
            for p in paths_to_clean:
                try:
                    _safe_unlink(_safe_host_path(f"{p}.aria2"))
                    if p.is_file():
                        _safe_unlink(p)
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
                        _safe_unlink(_safe_host_path(f"{cur}.aria2"))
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
            if self._tmp_dir:
                _safe_rmtree(self._tmp_dir)
                self._tmp_dir = ""
