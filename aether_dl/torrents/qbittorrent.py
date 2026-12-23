# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Isolated loopback `qbittorrent-nox` / headless `qbittorrent` WebUI API BitTorrent backend."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

import httpx

from ..net_utils import callable_accepts_kwarg
from .bencode import (
    _enrich_magnet_trackers,
    _normalize_infohash_hex,
    _require_magnet_infohash_hex,
    inject_trackers_into_torrent,
    parse_magnet_url,
    parse_torrent_bytes,
)
from .common import (
    _PooledHttpRpcMixin,
    _RpcClientProxy,
    _atomic_write_bytes,
    _normalize_daemon_save_dir,
    _normalized_bt_status,
    _popen_daemon_kwargs,
    _qb_dht_cache_path,
    _register_daemon_atexit,
    _safe_host_path,
    _safe_rmtree,
    _should_trigger_stall_reannounce,
    _terminate_daemon_proc,
)
from .hooks import _find_qbittorrent_binary, _free_port


class QBittorrentRpcManager(_PooledHttpRpcMixin):
    """Manages an isolated, loopback-only qbittorrent-nox daemon (libtorrent-rasterbar)."""

    engine_id = "qbittorrent"

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._settings_rpc_lock = threading.Lock()
        self._proc: subprocess.Popen[bytes] | None = None
        self._port = 0
        self._base_url = ""
        self._webui_user = "aether"
        self._webui_pass = ""
        self._tmp_dir = ""
        self._meta_times: dict[str, tuple[Any, ...]] = {}
        self._hash_aliases: dict[str, str] = {}
        self._alt_hashes: dict[str, str] = {}
        self._enable_dht = True
        self._init_rpc_pool()
        _register_daemon_atexit(self)

    @staticmethod
    def _pbkdf2_password_hash(password: str) -> str:
        """Encode a qBittorrent WebUI PBKDF2-HMAC-SHA512 digest (`@ByteArray(<b64_salt>:<b64_dk>)`)."""
        salt = secrets.token_bytes(16)
        dk = hashlib.pbkdf2_hmac("sha512", password.encode("utf-8"), salt, 100_000, dklen=64)
        b64_salt = base64.b64encode(salt).decode("ascii")
        b64_dk = base64.b64encode(dk).decode("ascii")
        return f"@ByteArray({b64_salt}:{b64_dk})"

    @staticmethod
    def _write_private_config(path: Path, text: str) -> None:
        """Write config text with 0o600 permissions on POSIX so per-launch credentials stay user-private."""
        data = text.encode("utf-8")
        if os.name != "nt":
            fd = os.open(os.fspath(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, data)
            finally:
                os.close(fd)
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
        else:
            path.write_bytes(data)

    def _csrf_headers(self) -> dict[str, str]:
        base = self._base_url.rstrip("/")
        if not base:
            return {}
        return {"Referer": f"{base}/", "Origin": base}

    def _login_client(self, client: Any) -> bool:
        with self._lock:
            user = self._webui_user
            pw = self._webui_pass
            base = self._base_url
        if not base or not pw:
            return False
        r = client.post(
            f"{base}/api/v2/auth/login",
            data={"username": user, "password": pw},
            headers=self._csrf_headers(),
        )
        txt = str(getattr(r, "text", "") or "").strip().lower()
        return getattr(r, "status_code", 0) == 200 and txt.startswith("ok")

    def _rpc_get(self, client: Any, path: str, *, params: dict[str, Any] | None = None) -> Any:
        url = f"{self._base_url}{path}"
        kw: dict[str, Any] = {}
        if params is not None:
            kw["params"] = params
        hdrs = self._csrf_headers()
        if hdrs and (
            isinstance(client, _RpcClientProxy)
            or (isinstance(httpx.Client, type) and isinstance(client, httpx.Client))
            or callable_accepts_kwarg(client.get, "headers")
        ):
            kw["headers"] = hdrs
        r = client.get(url, **kw)
        if getattr(r, "status_code", 0) == 403 and self._login_client(client):
            r = client.get(url, **kw)
        return r

    def _rpc_post(
        self,
        client: Any,
        path: str,
        *,
        data: dict[str, Any] | None = None,
        files: dict[str, Any] | None = None,
    ) -> Any:
        url = f"{self._base_url}{path}"
        kw: dict[str, Any] = {}
        if data is not None:
            kw["data"] = data
        if files is not None:
            kw["files"] = files
        hdrs = self._csrf_headers()
        if hdrs:
            kw["headers"] = hdrs
        r = client.post(url, **kw)
        if getattr(r, "status_code", 0) == 403 and self._login_client(client):
            r = client.post(url, **kw)
        return r

    @staticmethod
    def _qb_hash(info_hash: str) -> str:
        """Normalize v1 (40-char) or pure v2 (64-char) hex infohash to qBittorrent's 40-char TorrentID."""
        return (info_hash or "").strip().lower()[:40]

    def _query_hashes(self, gid: str) -> str:
        """Return qBittorrent TorrentID(s) to target for a v1, v2, or hybrid torrent."""
        key = self._qb_hash(gid)
        with self._lock:
            alias = self._hash_aliases.get(key)
            if alias:
                return alias
            alt = self._alt_hashes.get(key)
        return f"{key}|{alt}" if (alt and alt != key) else key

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
                raise RuntimeError("qbittorrent-nox is shutting down")
            self._enable_dht = bool(enable_dht)
            lport = max(1024, min(65535, int(listen_port)))
            peers_n = max(10, min(500, int(max_peers)))
            cpus = os.cpu_count() or 4
            if self._proc is None or self._proc.poll() is not None:
                qb_bin = _find_qbittorrent_binary()
                if not qb_bin:
                    raise RuntimeError("qbittorrent-nox is not installed.")
                self._port = _free_port()
                self._base_url = f"http://127.0.0.1:{self._port}"
                self._webui_user = "aether"
                self._webui_pass = secrets.token_urlsafe(24)
                pb_digest = self._pbkdf2_password_hash(self._webui_pass)
                self._close_http_client_locked()
                if self._tmp_dir:
                    _safe_rmtree(self._tmp_dir)
                self._tmp_dir = tempfile.mkdtemp(prefix="aether-qb-")
                tmp_root = _safe_host_path(self._tmp_dir)
                cfg_dir = tmp_root / "qBittorrent" / "config"
                data_dir = tmp_root / "qBittorrent" / "data" / "BT_backup"
                cfg_dir.mkdir(parents=True, exist_ok=True)
                data_dir.mkdir(parents=True, exist_ok=True)
                if enable_dht:
                    qb_dht = _qb_dht_cache_path()
                    if qb_dht.is_file() and qb_dht.stat().st_size > 0:
                        try:
                            shutil.copy2(qb_dht, data_dir / "dht_state")
                        except OSError:
                            pass
                qb_stem = os.path.splitext(os.path.basename(qb_bin))[0].lower()
                gui_minimize_prefs = (
                    "General\\StartMinimized=true\n"
                    "General\\MinimizeToTray=true\n"
                    if qb_stem != "qbittorrent-nox"
                    else ""
                )
                cfg_text = (
                    "[LegalNotice]\n"
                    "Accepted=true\n\n"
                    "[BitTorrent]\n"
                    f"Session\\Port={lport}\n"
                    f"Session\\DHTEnabled={'true' if enable_dht else 'false'}\n"
                    f"Session\\PeXEnabled={'true' if enable_dht else 'false'}\n"
                    f"Session\\LSDEnabled={'true' if enable_dht else 'false'}\n"
                    f"Session\\Encryption={1 if require_encryption else 0}\n"
                    f"Session\\MaxConnectionsPerTorrent={peers_n}\n"
                    f"Session\\MaxConnections={max(500, peers_n * 4)}\n"
                    f"Session\\GlobalDLSpeedLimit={max(0, int(dl_limit_kbps))}\n"
                    f"Session\\GlobalUPSpeedLimit={max(0, int(ul_limit_kbps))}\n"
                    "Session\\BTProtocol=Both\n"
                    "Session\\QueueingSystemEnabled=false\n"
                    "Session\\AnnounceToAllTiers=true\n"
                    "Session\\AnnounceToAllTrackers=true\n"
                    "Session\\DisableAutoTMMByDefault=true\n\n"
                    "[Preferences]\n"
                    f"{gui_minimize_prefs}"
                    "Connection\\UPnP=true\n"
                    "WebUI\\Enabled=true\n"
                    "WebUI\\Address=127.0.0.1\n"
                    f"WebUI\\Port={self._port}\n"
                    f"WebUI\\Username={self._webui_user}\n"
                    f'WebUI\\Password_PBKDF2="{pb_digest}"\n'
                    "WebUI\\LocalHostAuth=true\n"
                    "WebUI\\AuthSubnetWhitelistEnabled=false\n"
                    "WebUI\\CSRFProtection=true\n"
                    "WebUI\\HostHeaderValidation=true\n"
                )
                self._write_private_config(cfg_dir / "qBittorrent.conf", cfg_text)
                self._write_private_config(cfg_dir / "qBittorrent.ini", cfg_text)

                try:
                    qb_cmd = [
                        qb_bin,
                        f"--profile={_normalize_daemon_save_dir(self._tmp_dir)}",
                    ]
                    if qb_stem == "qbittorrent-nox":
                        qb_cmd.extend([f"--webui-port={self._port}", "--confirm-legal-notice"])
                    else:
                        # Desktop qbittorrent.exe rejects --webui-port; WebUI\Port is already configured in qBittorrent.ini
                        qb_cmd.append("--no-splash")
                    self._proc = subprocess.Popen(
                        qb_cmd,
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
                with self._rpc_client(timeout=2.0) as client:
                    while time.monotonic() < deadline:
                        if self._proc.poll() is not None:
                            self._cleanup_failed_start()
                            raise RuntimeError("qbittorrent-nox exited unexpectedly")
                        try:
                            if self._login_client(client):
                                r = self._rpc_get(client, "/api/v2/app/version")
                                if r.status_code == 200:
                                    ready = True
                                    break
                        except Exception:
                            pass
                        time.sleep(0.12)
                if not ready:
                    self._cleanup_failed_start()
                    raise RuntimeError("Timed out waiting for qbittorrent-nox WebUI")

                try:
                    startup_prefs = {
                        "queueing_enabled": False,
                        "max_active_downloads": -1,
                        "max_active_uploads": -1,
                        "max_active_torrents": -1,
                        "announce_to_all_tiers": True,
                        "announce_to_all_trackers": True,
                        "max_connec": max(500, peers_n * 4),
                        "max_connec_per_torrent": peers_n,
                        "max_uploads": max(60, peers_n),
                        "max_uploads_per_torrent": max(20, peers_n // 2),
                        "connection_speed": 150,
                        "async_io_threads": min(16, max(8, cpus)),
                        "hashing_threads": min(4, max(2, cpus // 2)),
                        "checking_memory_use": 256,
                        "peer_turnover": 8,
                        "peer_turnover_interval": 120,
                        "max_concurrent_http_announces": 75,
                        "stop_tracker_timeout": 2,
                        "send_buffer_watermark": 10240,
                        "send_buffer_low_watermark": 1024,
                        "send_buffer_watermark_factor": 150,
                        "file_pool_size": 500,
                        "bittorrent_protocol": 0,
                        "utp_tcp_mixed_mode": 0,
                        "limit_tcp_overhead": False,
                        "save_resume_data_interval": 0,
                        "dht": bool(enable_dht),
                        "pex": bool(enable_dht),
                        "lsd": bool(enable_dht),
                        "encryption": 1 if require_encryption else 0,
                        "listen_port": lport,
                        "upnp": True,
                    }
                    with self._rpc_client(timeout=4.0) as client:
                        self._rpc_post(
                            client,
                            "/api/v2/app/setPreferences",
                            data={"json": json.dumps(startup_prefs)},
                        )
                except Exception:
                    pass

        self.update_global_limits(
            dl_limit_kbps,
            ul_limit_kbps,
            max_peers=max_peers,
            sequential=sequential,
            enable_dht=enable_dht,
            require_encryption=require_encryption,
            listen_port=listen_port,
        )

    def add_magnet(self, magnet_url: str, save_dir: str, sequential: bool = False) -> str:
        norm_save_dir = _normalize_daemon_save_dir(save_dir)
        meta = parse_magnet_url(magnet_url)
        info_hash = self._qb_hash(_require_magnet_infohash_hex(magnet_url))
        v2_hex = _normalize_infohash_hex(str(meta.get("info_hash_v2") or ""))
        v2_trunc = self._qb_hash(v2_hex) if v2_hex else ""
        enriched = _enrich_magnet_trackers(magnet_url)
        data = {
            "urls": enriched,
            "savepath": norm_save_dir,
            "sequentialDownload": "true" if sequential else "false",
            "firstLastPiecePrio": "true" if sequential else "false",
        }
        with self._rpc_client(timeout=8.0) as client:
            r = self._rpc_post(client, "/api/v2/torrents/add", data=data)
            r.raise_for_status()
            if (r.text or "").strip().lower().startswith("fail"):
                raise RuntimeError(f"qBittorrent rejected magnet link: {r.text.strip()}")
        now = time.monotonic()
        with self._lock:
            self._meta_times[info_hash] = (now, 0.0)
            self._hash_aliases.pop(info_hash, None)
            if v2_trunc and v2_trunc != info_hash:
                self._alt_hashes[info_hash] = v2_trunc
            else:
                self._alt_hashes.pop(info_hash, None)
        self.unpause(info_hash)
        return info_hash

    def add_torrent_b64(self, torrent_b64: str, save_dir: str, sequential: bool = False) -> str:
        norm_save_dir = _normalize_daemon_save_dir(save_dir)
        raw = inject_trackers_into_torrent(base64.b64decode(torrent_b64))
        parsed = parse_torrent_bytes(raw)
        info_hash = self._qb_hash(str(parsed["info_hash"]))
        v2_trunc = self._qb_hash(str(parsed.get("info_hash_v2") or ""))
        data = {
            "savepath": norm_save_dir,
            "sequentialDownload": "true" if sequential else "false",
            "firstLastPiecePrio": "true" if sequential else "false",
        }
        files = {"torrents": ("download.torrent", raw, "application/x-bittorrent")}
        with self._rpc_client(timeout=8.0) as client:
            r = self._rpc_post(client, "/api/v2/torrents/add", data=data, files=files)
            r.raise_for_status()
            if (r.text or "").strip().lower().startswith("fail"):
                raise RuntimeError(f"qBittorrent rejected .torrent file: {r.text.strip()}")
        now = time.monotonic()
        with self._lock:
            self._meta_times[info_hash] = (now, 0.0)
            self._hash_aliases.pop(info_hash, None)
            if v2_trunc and v2_trunc != info_hash:
                self._alt_hashes[info_hash] = v2_trunc
            else:
                self._alt_hashes.pop(info_hash, None)
        self.unpause(info_hash)
        return info_hash

    def tell_status(self, gid: str) -> dict[str, Any]:
        key = self._qb_hash(gid)
        query_h = self._query_hashes(key)
        with self._lock:
            alt = self._alt_hashes.get(key, "")
        with self._rpc_client(timeout=6.0) as client:
            r = self._rpc_get(client, "/api/v2/torrents/info", params={"hashes": query_h})
            r.raise_for_status()
            rows = r.json()
            if not rows:
                # Fallback scan catches hybrid torrents re-keyed by libtorrent 2.0 from v1 to truncated v2
                r_all = self._rpc_get(client, "/api/v2/torrents/info")
                r_all.raise_for_status()
                cands = {c for c in (key, alt) if c}
                for row in r_all.json() or []:
                    r_h = str(row.get("hash") or "").lower()
                    r_v1 = str(row.get("infohash_v1") or "").lower()
                    r_v2 = str(row.get("infohash_v2") or "").lower()[:40]
                    if any(x in cands for x in (r_h, r_v1, r_v2) if x):
                        rows = [row]
                        break
        if not rows:
            with self._lock:
                meta = self._meta_times.get(key)
            if meta is not None and (time.monotonic() - meta[0]) < 4.0:
                return _normalized_bt_status(
                    gid=key,
                    status="active",
                    total_bytes=0,
                    completed_bytes=0,
                    upload_bytes=0,
                    dl_bps=0,
                    ul_bps=0,
                    connections=0,
                    seeders=0,
                    name="",
                )
            return {"status": "removed"}
        t = rows[0]
        actual_hash = str(t.get("hash") or key).lower()
        if actual_hash:
            with self._lock:
                self._hash_aliases[key] = actual_hash
        qstate = str(t.get("state") or "")
        total = max(0, int(t.get("total_size") or t.get("size") or 0))
        completed = max(0, int(t.get("completed") or 0))
        if qstate in ("error", "missingFiles"):
            return {"status": "error", "errorMessage": f"qBittorrent state: {qstate}"}
        if qstate in ("pausedUP", "stoppedUP"):
            a_status = "complete"
            if total > 0:
                completed = total
        elif qstate in ("pausedDL", "stoppedDL"):
            a_status = "paused"
        else:
            a_status = "active"
            if qstate in ("uploading", "stalledUP", "forcedUP", "queuedUP") and total > 0:
                completed = total
            elif qstate in ("checkingDL", "checkingUP", "checkingResumeData") and total > 0 and completed >= total:
                completed = max(0, total - 1)

        peers_conn = int(t.get("num_leechs") or 0) + int(t.get("num_seeds") or 0)
        dl_bps = int(t.get("dlspeed") or 0)
        is_finished = total > 0 and completed >= total
        with self._lock:
            do_reann = a_status == "active" and not is_finished and _should_trigger_stall_reannounce(self._meta_times, key, peers_conn, dl_bps)
        if do_reann:
            try:
                with self._rpc_client(timeout=4.0) as client:
                    self._rpc_post(client, "/api/v2/torrents/reannounce", data={"hashes": actual_hash or key})
            except Exception:
                pass

        return _normalized_bt_status(
            gid=actual_hash or key,
            status=a_status,
            total_bytes=total,
            completed_bytes=completed,
            upload_bytes=int(t.get("uploaded") or 0),
            dl_bps=dl_bps,
            ul_bps=int(t.get("upspeed") or 0),
            connections=peers_conn,
            seeders=int(t.get("num_seeds") or 0),
            name="" if qstate in ("metaDL", "forcedMetaDL") else str(t.get("name") or ""),
        )

    def _post_action_with_legacy(self, v5_ep: str, v4_ep: str, gid: str) -> None:
        hashes = self._query_hashes(gid)
        with self._rpc_client(timeout=5.0) as client:
            r = self._rpc_post(client, f"/api/v2/torrents/{v5_ep}", data={"hashes": hashes})
            if r.status_code == 404:
                self._rpc_post(client, f"/api/v2/torrents/{v4_ep}", data={"hashes": hashes})

    def pause(self, gid: str) -> None:
        try:
            self._post_action_with_legacy("stop", "pause", gid)
        except Exception:
            pass

    def unpause(self, gid: str) -> None:
        try:
            self._post_action_with_legacy("start", "resume", gid)
        except Exception:
            pass

    def remove(self, gid: str, delete_files: bool = False) -> None:
        key = self._qb_hash(gid)
        hashes = self._query_hashes(key)
        with self._lock:
            self._meta_times.pop(key, None)
            self._hash_aliases.pop(key, None)
            self._alt_hashes.pop(key, None)
        try:
            with self._rpc_client(timeout=5.0) as client:
                self._rpc_post(
                    client,
                    "/api/v2/torrents/delete",
                    data={"hashes": hashes, "deleteFiles": "true" if delete_files else "false"},
                )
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
        prefs: dict[str, Any] = {
            "dl_limit": int(dl_limit_kbps) * 1024 if dl_limit_kbps > 0 else 0,
            "up_limit": int(ul_limit_kbps) * 1024 if ul_limit_kbps > 0 else 0,
        }
        if max_peers is not None:
            peers_n = max(10, min(500, int(max_peers)))
            prefs["max_connec_per_torrent"] = peers_n
            prefs["max_connec"] = max(500, peers_n * 4)
            prefs["max_uploads"] = max(60, peers_n)
            prefs["max_uploads_per_torrent"] = max(20, peers_n // 2)
        if enable_dht is not None:
            prefs["dht"] = bool(enable_dht)
            prefs["pex"] = bool(enable_dht)
            prefs["lsd"] = bool(enable_dht)
        if require_encryption is not None:
            prefs["encryption"] = 1 if require_encryption else 0
        if listen_port is not None:
            prefs["listen_port"] = max(1024, min(65535, int(listen_port)))
        with self._settings_rpc_lock:
            try:
                with self._rpc_client(timeout=5.0) as client:
                    self._rpc_post(
                        client,
                        "/api/v2/app/setPreferences",
                        data={"json": json.dumps(prefs)},
                    )
                    if sequential is not None:
                        r_info = self._rpc_get(client, "/api/v2/torrents/info")
                        if r_info.status_code == 200:
                            rows = r_info.json() or []
                            seq_toggle = [
                                str(row.get("hash") or "").lower()
                                for row in rows
                                if bool(row.get("seq_dl")) != bool(sequential) and row.get("hash")
                            ]
                            fl_toggle = [
                                str(row.get("hash") or "").lower()
                                for row in rows
                                if bool(row.get("f_l_piece_prio")) != bool(sequential) and row.get("hash")
                            ]
                            if seq_toggle:
                                self._rpc_post(
                                    client,
                                    "/api/v2/torrents/toggleSequentialDownload",
                                    data={"hashes": "|".join(seq_toggle)},
                                )
                            if fl_toggle:
                                self._rpc_post(
                                    client,
                                    "/api/v2/torrents/toggleFirstLastPiecePrio",
                                    data={"hashes": "|".join(fl_toggle)},
                                )
            except Exception:
                pass

    def shutdown(self) -> None:
        with self._lock:
            self._meta_times.clear()
            self._hash_aliases.clear()
            self._alt_hashes.clear()
            proc = self._proc
            if proc is not None:
                if proc.poll() is None and self._base_url:
                    try:
                        with self._rpc_client(timeout=2.0) as client:
                            self._rpc_post(client, "/api/v2/app/shutdown")
                        proc.wait(timeout=2.0)
                    except Exception:
                        pass
                _terminate_daemon_proc(proc)
                self._proc = None
            self._closed = True
            self._close_http_client_locked()
            if self._tmp_dir:
                if self._enable_dht:
                    for rel_parts in (
                        ("qBittorrent", "data", "BT_backup", "dht_state"),
                        ("qBittorrent", "config", "dht_state"),
                    ):
                        cand = _safe_host_path(self._tmp_dir, *rel_parts)
                        if cand.is_file():
                            try:
                                raw_dht = cand.read_bytes()
                                if raw_dht:
                                    _atomic_write_bytes(_qb_dht_cache_path(), raw_dht)
                                    break
                            except OSError:
                                pass
                _safe_rmtree(self._tmp_dir)
                self._tmp_dir = ""
