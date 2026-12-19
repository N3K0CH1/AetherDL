# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Isolated Unix-socket SCGI XML-RPC `rtorrent` (`libtorrent-rakshasa`) BitTorrent backend."""

from __future__ import annotations

import base64
import os
import re
import select
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import xmlrpc.client
from pathlib import Path
from typing import Any

try:
    import pty
except ImportError:  # pragma: no cover - unavailable on Windows
    pty = None  # type: ignore[assignment]
try:
    import resource
except ImportError:  # pragma: no cover - unavailable on Windows
    resource = None  # type: ignore[assignment]

from .bencode import (
    _enrich_magnet_trackers,
    _require_magnet_infohash_hex,
    inject_trackers_into_torrent,
    parse_torrent_bytes,
)
from .common import (
    _atomic_write_bytes,
    _normalize_daemon_save_dir,
    _normalized_bt_status,
    _register_daemon_atexit,
    _rt_dht_cache_path,
    _safe_rmtree,
    _should_trigger_stall_reannounce,
)
from .hooks import _find_binary


class RtorrentSessionManager:
    """Manages an isolated rTorrent process (libtorrent-rakshasa) via local Unix SCGI XML-RPC."""

    engine_id = "rtorrent"

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._settings_rpc_lock = threading.Lock()
        self._proc: subprocess.Popen[bytes] | None = None
        self._pty_master: int | None = None
        self._pty_stop_ev: threading.Event | None = None
        self._pty_thread: threading.Thread | None = None
        self._tmp_dir = ""
        self._sock_path = ""
        self._meta_times: dict[str, tuple[Any, ...]] = {}
        self._last_is_meta: dict[str, float] = {}
        self._save_dirs: dict[str, str] = {}
        self._enable_dht = True
        self._dht_bootstrapped = False
        self._closed = False
        _register_daemon_atexit(self)

    def _stop_pty_drain_locked(self) -> None:
        """Signal any active PTY drain thread to exit and close its master FD (single-owner FD lifetime)."""
        stop_ev = self._pty_stop_ev
        t = self._pty_thread
        fd = self._pty_master
        self._pty_stop_ev = None
        self._pty_thread = None
        self._pty_master = None
        if stop_ev is not None:
            stop_ev.set()
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=1.0)
        elif t is None and fd is not None:
            # Drain thread was never started (e.g. Popen failed before spawn) — close FD directly
            try:
                os.close(fd)
            except OSError:
                pass

    def _cleanup_failed_start(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is not None:
            if proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=1.5)
                except Exception:
                    pass
            if proc.poll() is None:
                try:
                    proc.kill()
                    proc.wait(timeout=1.0)
                except Exception:
                    pass
        self._stop_pty_drain_locked()
        if self._tmp_dir:
            _safe_rmtree(self._tmp_dir)
            self._tmp_dir = ""
        self._sock_path = ""

    @staticmethod
    def _encode_scgi_xmlrpc(method: str, params: tuple[Any, ...]) -> bytes:
        body = xmlrpc.client.dumps(params, methodname=method, encoding="utf-8", allow_none=False).encode("utf-8")
        scgi_headers = (
            f"CONTENT_LENGTH\x00{len(body)}\x00SCGI\x001\x00REQUEST_METHOD\x00POST\x00REQUEST_URI\x00/RPC2\x00"
        ).encode("ascii")
        return f"{len(scgi_headers)}:".encode("ascii") + scgi_headers + b"," + body

    _ILLEGAL_XML_CTRL_RE = re.compile(rb"[\x00-\x08\x0b\x0c\x0e-\x1f]")

    @classmethod
    def _parse_scgi_response(cls, raw: bytes) -> Any:
        if b"\r\n\r\n" in raw:
            _, xml_body = raw.split(b"\r\n\r\n", 1)
        elif b"\n\n" in raw:
            _, xml_body = raw.split(b"\n\n", 1)
        else:
            xml_body = raw
        xml_clean = cls._ILLEGAL_XML_CTRL_RE.sub(b"", xml_body)
        results, _ = xmlrpc.client.loads(xml_clean)
        return results[0] if len(results) == 1 else results

    def _scgi_call(self, method: str, *params: Any) -> Any:
        af_unix = getattr(socket, "AF_UNIX", None)
        if af_unix is None:
            raise RuntimeError("rTorrent Unix SCGI sockets are not supported on Windows")
        packet = self._encode_scgi_xmlrpc(method, params)
        with socket.socket(af_unix, socket.SOCK_STREAM) as sock:
            sock.settimeout(6.0)
            sock.connect(self._sock_path)
            sock.sendall(packet)
            chunks: list[bytes] = []
            while True:
                buf = sock.recv(65536)
                if not buf:
                    break
                chunks.append(buf)
        return self._parse_scgi_response(b"".join(chunks))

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
                raise RuntimeError("rtorrent is shutting down")
            if os.name == "nt" or pty is None:
                raise RuntimeError(
                    "rTorrent is not supported on Windows (use libtorrent, qBittorrent, Transmission, or aria2c)."
                )
            self._enable_dht = bool(enable_dht)
            if self._proc is None or self._proc.poll() is not None:
                rt_bin = _find_binary("rtorrent")
                if not rt_bin:
                    raise RuntimeError("rtorrent (libtorrent-rakshasa) is not installed.")
                if self._tmp_dir:
                    _safe_rmtree(self._tmp_dir)
                self._tmp_dir = tempfile.mkdtemp(prefix="aether-rt-")
                sess_dir = Path(self._tmp_dir) / "session"
                dl_dir = Path(self._tmp_dir) / "dl"
                sess_dir.mkdir(parents=True, exist_ok=True)
                dl_dir.mkdir(parents=True, exist_ok=True)
                if enable_dht:
                    rt_dht = _rt_dht_cache_path()
                    if rt_dht.is_file() and rt_dht.stat().st_size > 0:
                        try:
                            shutil.copy2(rt_dht, sess_dir / "rtorrent.dht_cache")
                        except OSError:
                            pass
                self._sock_path = str(Path(self._tmp_dir) / "rpc.sock")
                rc_path = Path(self._tmp_dir) / "rtorrent.rc"

                lport = max(1024, min(65535, int(listen_port)))
                peers_n = max(10, min(500, int(max_peers)))
                min_peers_n = min(peers_n, max(20, peers_n // 2))
                dl_kb = max(0, int(dl_limit_kbps))
                ul_kb = max(0, int(ul_limit_kbps))
                enc_line = (
                    "require,require_RC4,allow_incoming,try_outgoing"
                    if require_encryption
                    else "allow_incoming,try_outgoing,enable_retry"
                )
                dht_bootstrap_rc = ""
                if enable_dht:
                    dht_bootstrap_rc = (
                        'schedule2 = aether_dht_1, 1, 0, "dht.add_node=router.bittorrent.com:6881"\n'
                        'schedule2 = aether_dht_2, 2, 0, "dht.add_node=dht.transmissionbt.com:6881"\n'
                        'schedule2 = aether_dht_3, 3, 0, "dht.add_node=router.utorrent.com:6881"\n'
                        'schedule2 = aether_dht_4, 4, 0, "dht.add_node=dht.libtorrent.org:25401"\n'
                    )
                self._dht_bootstrapped = bool(enable_dht)
                soft_nofile = 1024
                if resource is not None and hasattr(resource, "RLIMIT_NOFILE"):
                    try:
                        soft_nofile = int(resource.getrlimit(resource.RLIMIT_NOFILE)[0])
                    except Exception:
                        soft_nofile = 1024
                if soft_nofile <= 0:
                    soft_nofile = 1024
                fd_limit_rc = ""
                if soft_nofile >= 1024:
                    max_open_sockets = min(2048, soft_nofile // 2)
                    max_open_files = min(1024, max(128, soft_nofile // 3))
                    fd_limit_rc = (
                        f"network.max_open_sockets.set = {max_open_sockets}\n"
                        f"network.max_open_files.set = {max_open_files}\n"
                    )
                def _rc_quote(val: Any) -> str:
                    s = str(val).replace("\\", "\\\\").replace('"', '\\"')
                    return f'"{s}"'

                rc_text = (
                    f"network.scgi.open_local = {_rc_quote(self._sock_path)}\n"
                    "network.xmlrpc.size_limit.set = 16M\n"
                    f"session.path.set = {_rc_quote(sess_dir)}\n"
                    f"directory.default.set = {_rc_quote(dl_dir)}\n"
                    f"network.port_range.set = {lport}-{min(65535, lport + 10)}\n"
                    "network.port_random.set = no\n"
                    f"{fd_limit_rc}"
                    "pieces.memory.max.set = 2048M\n"
                    # Leave receive/send buffers at 0 so Linux kernel TCP auto-tuning scales freely up to tcp_rmem max
                    "network.receive_buffer.size.set = 0\n"
                    "network.send_buffer.size.set = 0\n"
                    f"dht.port.set = {lport}\n"
                    f"dht.mode.set = {'on' if enable_dht else 'off'}\n"
                    f"protocol.pex.set = {'yes' if enable_dht else 'no'}\n"
                    f"protocol.encryption.set = {enc_line}\n"
                    "trackers.use_udp.set = yes\n"
                    "trackers.numwant.set = 100\n"
                    "throttle.max_downloads.global.set = 0\n"
                    "throttle.max_uploads.global.set = 0\n"
                    f"throttle.max_downloads.set = {max(50, peers_n)}\n"
                    f"throttle.max_uploads.set = {max(25, peers_n // 2)}\n"
                    f"throttle.min_peers.normal.set = {min_peers_n}\n"
                    f"throttle.max_peers.normal.set = {peers_n}\n"
                    f"throttle.min_peers.seed.set = {min(peers_n, 20)}\n"
                    f"throttle.max_peers.seed.set = {peers_n}\n"
                    f"throttle.global_down.max_rate.set_kb = {dl_kb}\n"
                    f"throttle.global_up.max_rate.set_kb = {ul_kb}\n"
                    "system.umask.set = 0022\n"
                    f"{dht_bootstrap_rc}"
                )
                rc_path.write_text(rc_text, encoding="utf-8")

                self._stop_pty_drain_locked()

                master_fd, slave_fd = pty.openpty()
                self._pty_master = master_fd
                try:
                    self._proc = subprocess.Popen(
                        [rt_bin, "-n", "-D", "-o", f"import={rc_path}"],
                        stdin=slave_fd,
                        stdout=slave_fd,
                        stderr=slave_fd,
                        start_new_session=True,
                    )
                except Exception:
                    self._stop_pty_drain_locked()
                    _safe_rmtree(self._tmp_dir)
                    self._tmp_dir = ""
                    raise
                finally:
                    os.close(slave_fd)

                pty_stop_ev = threading.Event()
                self._pty_stop_ev = pty_stop_ev

                def _drain_pty(fd: int, stop_ev: threading.Event) -> None:
                    poller = select.poll() if hasattr(select, "poll") else None
                    if poller is not None:
                        poller.register(fd, select.POLLIN)
                    try:
                        while not stop_ev.is_set():
                            try:
                                if poller is not None:
                                    events = poller.poll(200)
                                else:
                                    events, _, _ = select.select([fd], [], [], 0.2)
                            except (OSError, ValueError):
                                break
                            if not events:
                                continue
                            try:
                                chunk = os.read(fd, 4096)
                                if not chunk:
                                    break
                            except OSError:
                                break
                    finally:
                        try:
                            os.close(fd)
                        except OSError:
                            pass

                pty_t = threading.Thread(
                    target=_drain_pty,
                    args=(master_fd, pty_stop_ev),
                    name="aether-rt-pty",
                    daemon=True,
                )
                self._pty_thread = pty_t
                pty_t.start()

                deadline = time.monotonic() + 6.0
                ready = False
                while time.monotonic() < deadline:
                    if self._proc.poll() is not None:
                        self._cleanup_failed_start()
                        raise RuntimeError("rtorrent process exited unexpectedly")
                    if os.path.exists(self._sock_path):
                        try:
                            self._scgi_call("system.client_version")
                            ready = True
                            break
                        except Exception:
                            pass
                    time.sleep(0.1)
                if not ready:
                    self._cleanup_failed_start()
                    raise RuntimeError("Timed out waiting for rTorrent SCGI XML-RPC socket")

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
        info_hash = _require_magnet_infohash_hex(magnet_url).upper()
        if len(info_hash) != 40:
            raise RuntimeError(
                "rTorrent does not support pure BitTorrent v2 torrents/magnets (use libtorrent or qBittorrent)."
            )
        enriched = _enrich_magnet_trackers(magnet_url)
        norm_save_dir = _normalize_daemon_save_dir(save_dir)
        safe_dir = norm_save_dir.replace("\\", "\\\\").replace('"', '\\"')
        self._scgi_call("load.start", "", enriched, f'd.directory.set="{safe_dir}"')
        try:
            self._scgi_call("d.start", info_hash)
        except Exception:
            pass
        now = time.monotonic()
        with self._lock:
            self._meta_times[info_hash] = (now, 0.0)
            self._save_dirs[info_hash] = norm_save_dir
        return info_hash

    def add_torrent_b64(self, torrent_b64: str, save_dir: str, sequential: bool = False) -> str:
        raw = inject_trackers_into_torrent(base64.b64decode(torrent_b64))
        info_hash = str(parse_torrent_bytes(raw)["info_hash"]).upper()
        if len(info_hash) != 40:
            raise RuntimeError(
                "rTorrent does not support pure BitTorrent v2 torrents/magnets (use libtorrent or qBittorrent)."
            )
        norm_save_dir = _normalize_daemon_save_dir(save_dir)
        safe_dir = norm_save_dir.replace("\\", "\\\\").replace('"', '\\"')
        self._scgi_call("load.raw_start", "", xmlrpc.client.Binary(raw), f'd.directory.set="{safe_dir}"')
        try:
            self._scgi_call("d.start", info_hash)
        except Exception:
            pass
        now = time.monotonic()
        with self._lock:
            self._meta_times[info_hash] = (now, 0.0)
            self._save_dirs[info_hash] = norm_save_dir
        return info_hash

    def tell_status(self, gid: str) -> dict[str, Any]:
        h = gid.upper()
        calls = [
            {"methodName": "d.name", "params": [h]},
            {"methodName": "d.size_bytes", "params": [h]},
            {"methodName": "d.completed_bytes", "params": [h]},
            {"methodName": "d.up.total", "params": [h]},
            {"methodName": "d.down.rate", "params": [h]},
            {"methodName": "d.up.rate", "params": [h]},
            {"methodName": "d.peers_connected", "params": [h]},
            {"methodName": "d.peers_complete", "params": [h]},
            {"methodName": "d.state", "params": [h]},
            {"methodName": "d.complete", "params": [h]},
            {"methodName": "d.message", "params": [h]},
            {"methodName": "d.is_meta", "params": [h]},
            {"methodName": "d.hashing", "params": [h]},
        ]

        def _missing_or_grace() -> dict[str, Any]:
            now_m = time.monotonic()
            with self._lock:
                meta = self._meta_times.get(h)
                last_meta_ts = self._last_is_meta.get(h, 0.0)
            in_add_grace = meta is not None and (now_m - meta[0]) < 5.0
            in_meta_handoff = last_meta_ts > 0.0 and (now_m - last_meta_ts) < 6.0
            if in_add_grace or in_meta_handoff:
                return _normalized_bt_status(
                    gid=h,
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

        try:
            res = self._scgi_call("system.multicall", calls)
        except xmlrpc.client.Fault:
            return _missing_or_grace()
        if not isinstance(res, list) or len(res) < 11:
            return _missing_or_grace()
        if any(isinstance(row, dict) and "faultCode" in row for row in res[:11]):
            return _missing_or_grace()

        def _val(idx: int, default: Any = 0) -> Any:
            if idx >= len(res):
                return default
            row = res[idx]
            return row[0] if isinstance(row, list) and row else default

        name = str(_val(0, "") or "")
        total = int(_val(1, 0) or 0)
        done = int(_val(2, 0) or 0)
        ul_bytes = int(_val(3, 0) or 0)
        dl_bps = int(_val(4, 0) or 0)
        ul_bps = int(_val(5, 0) or 0)
        peers = int(_val(6, 0) or 0)
        seeders = int(_val(7, 0) or 0)
        state = int(_val(8, 0) or 0)
        complete = int(_val(9, 0) or 0)
        msg = str(_val(10, "") or "")
        is_meta = int(_val(11, 0) or 0)
        hashing = int(_val(12, 0) or 0)

        if is_meta == 1:
            with self._lock:
                self._last_is_meta[h] = time.monotonic()
                do_meta_reann = bool(state) and _should_trigger_stall_reannounce(self._meta_times, h, peers, dl_bps)
            if do_meta_reann:
                try:
                    self._scgi_call("d.tracker_announce", h)
                except Exception:
                    pass
            return _normalized_bt_status(
                gid=h,
                status="active" if state else "paused",
                total_bytes=0,
                completed_bytes=0,
                upload_bytes=0,
                dl_bps=dl_bps,
                ul_bps=0,
                connections=peers,
                seeders=seeders,
                name="",
            )

        if hashing > 0:
            a_status = "active"
            if total > 0 and done >= total:
                done = max(0, total - 1)
        elif state == 0 and complete == 1:
            a_status = "complete"
        elif state == 0:
            a_status = "paused"
        else:
            a_status = "active"

        # Surface fatal disk/hash/storage errors while avoiding misclassifying paused/hashing torrents with transient notices
        msg_low = msg.lower()
        fatal_rt_tokens = (
            "no space",
            "disk full",
            "permission denied",
            "read-only",
            "input/output",
            "hash check",
            "storage error",
            "could not open",
            "could not create",
            "failed to open",
            "bad file",
            "invalid argument",
            "no such file",
            "file too large",
            "quota exceeded",
            "too many open files",
            "cannot allocate",
            "write failed",
        )
        if msg and state == 0 and complete == 0 and hashing == 0 and any(tok in msg_low for tok in fatal_rt_tokens):
            return {"status": "error", "errorMessage": msg}

        with self._lock:
            do_reann = a_status == "active" and complete == 0 and _should_trigger_stall_reannounce(self._meta_times, h, peers, dl_bps)
        if do_reann:
            try:
                self._scgi_call("d.tracker_announce", h)
            except Exception:
                pass

        return _normalized_bt_status(
            gid=h,
            status=a_status,
            total_bytes=total,
            completed_bytes=done,
            upload_bytes=ul_bytes,
            dl_bps=dl_bps,
            ul_bps=ul_bps,
            connections=peers,
            seeders=seeders,
            name=name,
        )

    def pause(self, gid: str) -> None:
        try:
            self._scgi_call("d.stop", gid.upper())
        except Exception:
            pass

    def unpause(self, gid: str) -> None:
        try:
            self._scgi_call("d.start", gid.upper())
        except Exception:
            pass

    def remove(self, gid: str, delete_files: bool = False) -> None:
        h = gid.upper()
        base_path_str = ""
        save_dir_str = ""
        t_name_str = ""
        is_meta = 0
        is_multi_file = 0
        with self._lock:
            recorded_save_dir = self._save_dirs.pop(h, "")
        if delete_files:
            try:
                is_meta = int(self._scgi_call("d.is_meta", h) or 0)
            except Exception:
                is_meta = 0
            try:
                base_path_str = str(self._scgi_call("d.base_path", h) or "").strip()
            except Exception:
                base_path_str = ""
            if recorded_save_dir:
                save_dir_str = recorded_save_dir
            else:
                try:
                    save_dir_str = str(self._scgi_call("d.directory", h) or "").strip()
                except Exception:
                    save_dir_str = ""
                try:
                    is_multi_file = int(self._scgi_call("d.is_multi_file", h) or 0)
                except Exception:
                    is_multi_file = 0
                if is_multi_file == 1:
                    try:
                        t_name_str = str(self._scgi_call("d.name", h) or "").strip()
                    except Exception:
                        t_name_str = ""
        with self._lock:
            self._meta_times.pop(h, None)
            self._last_is_meta.pop(h, None)
        try:
            self._scgi_call("d.stop", h)
        except Exception:
            pass
        try:
            self._scgi_call("d.erase", h)
        except Exception:
            pass
        if delete_files and is_meta == 0 and base_path_str and save_dir_str:
            p = Path(base_path_str)
            try:
                root_res = Path(save_dir_str).expanduser().resolve()
                p_res = p.resolve()
                # For resumed multi-file torrents where d.directory == d.base_path (<save_dir>/<name>),
                # require d.name to be a safe single-component name matching p.name before promoting root_res.
                clean_tname = t_name_str.split("/")[-1].split("\\")[-1].strip()
                if (
                    not recorded_save_dir
                    and is_multi_file == 1
                    and p_res == root_res
                    and p.is_dir()
                    and clean_tname
                    and clean_tname not in (".", "..")
                    and clean_tname == t_name_str
                    and p.name == clean_tname
                    and p_res != Path("/")
                    and p_res != Path.home().resolve()
                ):
                    root_res = p_res.parent
                # Never delete the parent save directory itself (e.g. during metadata resolution or empty base_path)
                if p_res != root_res and p_res.is_relative_to(root_res):
                    if p.is_dir():
                        _safe_rmtree(p)
                    elif p.is_file():
                        p.unlink(missing_ok=True)
            except OSError:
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
            need_dht_bootstrap = bool(enable_dht) and not self._dht_bootstrapped
            if enable_dht is not None:
                self._enable_dht = bool(enable_dht)
            active_hashes = list(self._meta_times.keys())
        with self._settings_rpc_lock:
            try:
                self._scgi_call("throttle.global_down.max_rate.set_kb", "", max(0, int(dl_limit_kbps)))
                self._scgi_call("throttle.global_up.max_rate.set_kb", "", max(0, int(ul_limit_kbps)))
                if max_peers is not None:
                    peers_n = max(10, min(500, int(max_peers)))
                    min_peers_n = min(peers_n, max(20, peers_n // 2))
                    self._scgi_call("throttle.min_peers.normal.set", "", min_peers_n)
                    self._scgi_call("throttle.max_peers.normal.set", "", peers_n)
                    self._scgi_call("throttle.max_peers.seed.set", "", peers_n)
                    for h in active_hashes:
                        try:
                            self._scgi_call("d.peers_max.set", h, peers_n)
                        except Exception:
                            pass
                if enable_dht is not None:
                    self._scgi_call("dht.mode.set", "", "on" if enable_dht else "off")
                    self._scgi_call("protocol.pex.set", "", "yes" if enable_dht else "no")
                    if need_dht_bootstrap:
                        for node in (
                            "router.bittorrent.com:6881",
                            "dht.transmissionbt.com:6881",
                            "router.utorrent.com:6881",
                            "dht.libtorrent.org:25401",
                        ):
                            try:
                                self._scgi_call("dht.add_node", "", node)
                            except Exception:
                                pass
                        with self._lock:
                            self._dht_bootstrapped = True
                if require_encryption is not None:
                    enc_args = (
                        ("require", "require_RC4", "allow_incoming", "try_outgoing")
                        if require_encryption
                        else ("allow_incoming", "try_outgoing", "enable_retry")
                    )
                    self._scgi_call("protocol.encryption.set", "", *enc_args)
            except Exception:
                pass

    def shutdown(self) -> None:
        with self._lock:
            self._closed = True
            self._meta_times.clear()
            self._last_is_meta.clear()
            self._save_dirs.clear()
            self._dht_bootstrapped = False
            proc = self._proc
            if proc is not None:
                if proc.poll() is None and self._sock_path and os.path.exists(self._sock_path):
                    try:
                        self._scgi_call("system.shutdown.quick", "")
                        proc.wait(timeout=2.0)
                    except Exception:
                        pass
                if proc.poll() is None:
                    try:
                        proc.terminate()
                        proc.wait(timeout=1.5)
                    except Exception:
                        pass
                if proc.poll() is None:
                    try:
                        proc.kill()
                        proc.wait(timeout=1.0)
                    except Exception:
                        pass
                self._proc = None
            self._stop_pty_drain_locked()
            if self._tmp_dir:
                dht_src = Path(self._tmp_dir) / "session" / "rtorrent.dht_cache"
                if self._enable_dht and dht_src.is_file():
                    try:
                        raw_dht = dht_src.read_bytes()
                        if raw_dht:
                            _atomic_write_bytes(_rt_dht_cache_path(), raw_dht)
                    except OSError:
                        pass
                _safe_rmtree(self._tmp_dir)
                self._tmp_dir = ""
            self._sock_path = ""
