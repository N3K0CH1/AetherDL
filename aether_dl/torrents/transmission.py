# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Isolated loopback `transmission-daemon` JSON-RPC BitTorrent backend."""

from __future__ import annotations

import base64
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
from typing import Any

from .bencode import _enrich_magnet_trackers, inject_trackers_into_torrent
from .common import (
    _PooledHttpRpcMixin,
    _atomic_write_bytes,
    _normalize_daemon_save_dir,
    _normalized_bt_status,
    _popen_daemon_kwargs,
    _register_daemon_atexit,
    _safe_host_path,
    _safe_rmtree,
    _should_trigger_stall_reannounce,
    _terminate_daemon_proc,
    _tr_dht_cache_path,
)
from .hooks import _find_binary, _free_port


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
        self._rpc_user = ""
        self._rpc_pass = ""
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
                self._rpc_user = f"aether-{secrets.token_hex(6)}"
                self._rpc_pass = secrets.token_urlsafe(24)
                if self._tmp_dir:
                    _safe_rmtree(self._tmp_dir)
                self._tmp_dir = tempfile.mkdtemp(prefix="aether-tr-")
                tr_settings_path = _safe_host_path(self._tmp_dir) / "settings.json"
                tr_settings_data = (
                    json.dumps(
                        {
                            "rpc-enabled": True,
                            "rpc-bind-address": "127.0.0.1",
                            "rpc-port": self._port,
                            "rpc-authentication-required": True,
                            "rpc-username": self._rpc_user,
                            "rpc-password": self._rpc_pass,
                            "rpc-whitelist-enabled": True,
                            "rpc-whitelist": "127.0.0.1",
                            "rpc-host-whitelist-enabled": True,
                            "rpc-host-whitelist": "127.0.0.1,localhost",
                        },
                        indent=2,
                    )
                    + "\n"
                ).encode("utf-8")
                if os.name != "nt":
                    s_fd = os.open(os.fspath(tr_settings_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                    try:
                        os.write(s_fd, tr_settings_data)
                    finally:
                        os.close(s_fd)
                    try:
                        os.chmod(tr_settings_path, 0o600)
                    except OSError:
                        pass
                else:
                    tr_settings_path.write_bytes(tr_settings_data)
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
                newly_started = True
            else:
                newly_started = False

        if newly_started:
            with self._settings_rpc_lock:
                try:
                    self._rpc_call(
                        "session-set",
                        {
                            "cache-size-mb": 128,
                            "upload-slots-per-torrent": 20,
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
        self.update_global_limits(
            dl_limit_kbps=dl_limit_kbps,
            ul_limit_kbps=ul_limit_kbps,
            max_peers=peers_n,
            sequential=sequential,
            enable_dht=enable_dht,
            require_encryption=require_encryption,
            listen_port=lport,
        )

    def _rpc_call(self, method: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {"method": method}
        if arguments:
            payload["arguments"] = arguments
        with self._rpc_client(timeout=6.0) as client:
            for _ in range(3):
                with self._lock:
                    sid = self._session_id
                    rpc_user = self._rpc_user
                    rpc_pass = self._rpc_pass
                headers: dict[str, str] = {}
                if sid:
                    headers["X-Transmission-Session-Id"] = sid
                if rpc_user or rpc_pass:
                    auth_tok = base64.b64encode(f"{rpc_user}:{rpc_pass}".encode("utf-8")).decode("ascii")
                    headers["Authorization"] = f"Basic {auth_tok}"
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
        meta_pct = t.get("metadataPercentComplete")
        has_meta = True if meta_pct is None else (float(meta_pct) >= 1.0)
        is_finished = has_meta and (not is_checking) and (bool(t.get("isFinished", False)) or (total > 0 and left == 0))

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
