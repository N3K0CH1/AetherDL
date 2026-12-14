# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""In-process `libtorrent-rasterbar` BitTorrent v1/v2 session backend."""

from __future__ import annotations

import base64
import os
import secrets
import sys
import threading
import time
from typing import Any

from .bencode import (
    _is_raw_torrent_private,
    _looks_like_private_magnet,
    inject_trackers_into_torrent,
    save_torrent_bytes_to_disk,
)
from .common import (
    DEFAULT_PUBLIC_TRACKERS,
    _atomic_write_bytes,
    _normalize_daemon_save_dir,
    _normalized_bt_status,
    _register_daemon_atexit,
    _should_trigger_stall_reannounce,
)
from .hooks import _import_libtorrent, _lt_dht_state_path


class LibtorrentSessionManager:
    """Native libtorrent-rasterbar BitTorrent session supporting uTP, UPnP/NAT-PMP, and multi-router DHT."""

    engine_id = "libtorrent"

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._ses: Any = None
        self._handles: dict[str, Any] = {}
        self._meta_times: dict[str, tuple[Any, ...]] = {}
        self._private_gids: set[str] = set()
        self._saved_meta_gids: set[str] = set()
        self._meta_processed_gids: set[str] = set()
        self._sequential_gids: set[str] = set()
        self._seq_applied_gids: set[str] = set()
        self._max_peers = 100
        self._enable_dht = True
        self._seq_counter = 0
        self._closed = False
        _register_daemon_atexit(self)

    @staticmethod
    def _require_lt() -> Any:
        lt = _import_libtorrent()
        if lt is None:
            raise RuntimeError(
                "libtorrent-rasterbar Python bindings are not installed (install python3-libtorrent or pip install libtorrent)."
            )
        return lt

    @staticmethod
    def _filter_lt_settings(lt: Any, settings: dict[str, Any]) -> dict[str, Any]:
        """Keep only keys supported by the installed libtorrent 1.2 / 2.x build."""
        try:
            if hasattr(lt, "default_settings"):
                defaults = lt.default_settings()
                if isinstance(defaults, dict) and defaults:
                    valid = set(defaults.keys())
                    return {k: v for k, v in settings.items() if k in valid}
            if hasattr(lt, "settings_pack"):
                sp_cls = lt.settings_pack
                return {k: v for k, v in settings.items() if hasattr(sp_cls, k)}
        except Exception:
            pass
        return dict(settings)

    @classmethod
    def _safe_apply_lt_settings(cls, ses: Any, lt: Any, settings: dict[str, Any]) -> None:
        """Apply libtorrent settings dict safely, falling back per-key if a build rejects any key."""
        filtered = cls._filter_lt_settings(lt, settings) if lt is not None else dict(settings)
        if not filtered or ses is None or not hasattr(ses, "apply_settings"):
            return
        try:
            ses.apply_settings(filtered)
        except Exception:
            for k, v in filtered.items():
                try:
                    ses.apply_settings({k: v})
                except Exception:
                    pass

    @classmethod
    def _safe_create_lt_session(cls, lt: Any, settings: dict[str, Any]) -> Any:
        """Instantiate libtorrent.session safely even if a setting key is unsupported on a 2.x build."""
        try:
            return lt.session(settings)
        except (KeyError, TypeError, ValueError):
            ses = lt.session()
            cls._safe_apply_lt_settings(ses, lt, settings)
            return ses

    @staticmethod
    def _apply_enc_settings(lt: Any, settings: dict[str, Any], require_encryption: bool) -> None:
        if hasattr(lt, "enc_policy"):
            pol = (
                getattr(lt.enc_policy, "pe_forced", getattr(lt.enc_policy, "forced", 0))
                if require_encryption
                else getattr(lt.enc_policy, "pe_enabled", getattr(lt.enc_policy, "enabled", 1))
            )
            settings["out_enc_policy"] = int(pol)
            settings["in_enc_policy"] = int(pol)
        if hasattr(lt, "enc_level"):
            lvl = (
                getattr(lt.enc_level, "pe_rc4", getattr(lt.enc_level, "rc4", 2))
                if require_encryption
                else getattr(lt.enc_level, "pe_both", getattr(lt.enc_level, "both", 3))
            )
            settings["allowed_enc_level"] = int(lvl)
        settings["prefer_rc4"] = bool(require_encryption)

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
        lt = self._require_lt()

        with self._lock:
            if self._closed:
                raise RuntimeError("libtorrent session is shutting down")
            lport = max(1024, min(65535, int(listen_port)))
            peers_n = max(10, min(500, int(max_peers)))
            self._max_peers = peers_n
            self._enable_dht = bool(enable_dht)
            dl_bps = int(dl_limit_kbps) * 1024 if dl_limit_kbps > 0 else 0
            ul_bps = int(ul_limit_kbps) * 1024 if ul_limit_kbps > 0 else 0
            cpus = os.cpu_count() or 4
            prefer_tcp_algo = int(
                getattr(getattr(lt, "bandwidth_mixed_algo_t", None), "prefer_tcp", 0)
            )
            raw_settings: dict[str, Any] = {
                "listen_interfaces": f"0.0.0.0:{lport},[::]:{lport}",
                "enable_dht": bool(enable_dht),
                "enable_lsd": bool(enable_dht),
                "enable_upnp": True,
                "enable_natpmp": True,
                "announce_to_all_tiers": True,
                "announce_to_all_trackers": True,
                "active_downloads": -1,
                "active_seeds": -1,
                "active_limit": -1,
                "dht_bootstrap_nodes": (
                    "router.bittorrent.com:6881,dht.transmissionbt.com:6881,"
                    "router.utorrent.com:6881,dht.libtorrent.org:25401,router.silotis.us:6881"
                ),
                "download_rate_limit": dl_bps,
                "upload_rate_limit": ul_bps,
                "connections_limit": max(500, peers_n * 4),
                # High-throughput session tuning (safe for both public and private trackers)
                "max_queued_disk_bytes": 128 * 1024 * 1024,
                "connection_speed": 150,
                "max_out_request_queue": 2000,
                "max_allowed_in_request_queue": 2500,
                "aio_threads": min(16, max(8, cpus)),
                "hashing_threads": min(4, max(2, cpus // 2)),
                "cache_size": 4096,  # lt 1.2 only (filtered out automatically on lt 2.0)
                "write_cache_line_size": 128,
                "read_cache_line_size": 128,
                "suggest_mode": 1,
                "send_buffer_watermark": 10 * 1024 * 1024,
                "send_buffer_low_watermark": 2 * 1024 * 1024,
                "send_buffer_watermark_factor": 150,
                "unchoke_slots_limit": 24,
                "whole_pieces_threshold": 5,
                "peer_turnover": 8,
                "peer_turnover_interval": 120,
                "tracker_receive_timeout": 5,
                "tracker_completion_timeout": 10,
                "mixed_mode_algorithm": prefer_tcp_algo,  # prefer_tcp (0) so uTP delay doesn't throttle fast TCP peers
                "file_pool_size": 500,
                "checking_mem_usage": 1024,
                "peer_connect_timeout": 8,
                "request_timeout": 20,
                "rate_limit_ip_overhead": False,
                "strict_end_game_mode": False,
                "allow_multiple_connections_per_ip": True,
                "smooth_connects": False,
                "max_concurrent_http_announces": 75,
                "inactivity_timeout": 30,
                "no_atime_storage": True,
                "max_peerlist_size": 4000,
                "request_queue_time": 3,
                "alert_mask": 0,
            }
            if sys.platform == "win32":
                # Raise Winsock 64 KiB default socket buffers on Windows; leave Linux at 0 for kernel TCP autotuning
                raw_settings["recv_socket_buffer_size"] = 2 * 1024 * 1024
                raw_settings["send_socket_buffer_size"] = 1 * 1024 * 1024
            self._apply_enc_settings(lt, raw_settings, bool(require_encryption))
            settings = self._filter_lt_settings(lt, raw_settings)

            if self._ses is None:
                dht_path = _lt_dht_state_path()
                ses_created = False
                if enable_dht and dht_path.exists() and hasattr(lt, "read_session_params"):
                    try:
                        raw_state = dht_path.read_bytes()
                        if raw_state:
                            sp = lt.read_session_params(raw_state)
                            if isinstance(getattr(sp, "settings", None), dict):
                                merged_s = dict(sp.settings)
                                merged_s.update(settings)
                                sp.settings = merged_s
                            else:
                                sp.settings = settings
                            self._ses = lt.session(sp)
                            ses_created = True
                    except Exception:
                        ses_created = False
                if not ses_created:
                    self._ses = self._safe_create_lt_session(lt, settings)
                    if enable_dht and dht_path.exists() and hasattr(self._ses, "load_state"):
                        try:
                            raw_state = dht_path.read_bytes()
                            if raw_state:
                                self._ses.load_state(lt.bdecode(raw_state))
                                self._safe_apply_lt_settings(self._ses, lt, settings)
                        except Exception:
                            pass
            else:
                self._safe_apply_lt_settings(self._ses, lt, settings)
                for g, h in list(self._handles.items()):
                    try:
                        if not h.is_valid():
                            continue
                        if hasattr(h, "set_max_connections"):
                            h.set_max_connections(peers_n)
                        if sequential:
                            self._sequential_gids.add(g)
                            self._enable_sequential(h, lt)
                        else:
                            self._sequential_gids.discard(g)
                            self._seq_applied_gids.discard(g)
                            self._disable_sequential(h, lt)
                    except Exception:
                        pass

    @staticmethod
    def _disable_sequential(handle: Any, lt: Any) -> None:
        if lt is not None and hasattr(lt, "torrent_flags") and hasattr(lt.torrent_flags, "sequential_download") and hasattr(handle, "unset_flags"):
            handle.unset_flags(lt.torrent_flags.sequential_download)
        elif hasattr(handle, "set_sequential_download"):
            handle.set_sequential_download(False)
        try:
            if hasattr(handle, "torrent_file") and hasattr(handle, "piece_priority"):
                ti = handle.torrent_file()
                if ti is not None:
                    num_p = int(ti.num_pieces())
                    plen = max(16384, int(ti.piece_length()))
                    head_n = min(num_p, max(1, (4 * 1024 * 1024 + plen - 1) // plen))
                    tail_n = min(num_p, max(1, (2 * 1024 * 1024 + plen - 1) // plen))
                    for p_idx in range(head_n):
                        if handle.piece_priority(p_idx) == 7:
                            handle.piece_priority(p_idx, 4)
                    for p_idx in range(max(head_n, num_p - tail_n), num_p):
                        if handle.piece_priority(p_idx) == 7:
                            handle.piece_priority(p_idx, 4)
        except Exception:
            pass

    @staticmethod
    def _enable_sequential(handle: Any, lt: Any) -> None:
        if hasattr(handle, "set_flags") and hasattr(lt, "torrent_flags") and hasattr(lt.torrent_flags, "sequential_download"):
            handle.set_flags(lt.torrent_flags.sequential_download)
        elif hasattr(handle, "set_sequential_download"):
            handle.set_sequential_download(True)
        # Prioritize first & last pieces for instant media preview seeking when metadata is available
        try:
            if hasattr(handle, "torrent_file") and hasattr(handle, "piece_priority"):
                ti = handle.torrent_file()
                if ti is not None:
                    num_p = int(ti.num_pieces())
                    plen = max(16384, int(ti.piece_length()))
                    head_n = min(num_p, max(1, (4 * 1024 * 1024 + plen - 1) // plen))
                    tail_n = min(num_p, max(1, (2 * 1024 * 1024 + plen - 1) // plen))
                    for p_idx in range(head_n):
                        handle.piece_priority(p_idx, 7)
                    for p_idx in range(max(head_n, num_p - tail_n), num_p):
                        handle.piece_priority(p_idx, 7)
        except Exception:
            pass

    def _register_handle(self, handle: Any, *, is_private: bool = False, sequential: bool = False) -> str:
        # Reuse existing GID if handle is already tracked so removing one GID never destroys a duplicate's handle
        for existing_gid, existing_h in list(self._handles.items()):
            try:
                if existing_h == handle:
                    if is_private:
                        self._private_gids.add(existing_gid)
                    if sequential:
                        self._sequential_gids.add(existing_gid)
                    return existing_gid
            except Exception:
                pass
        if hasattr(handle, "set_max_connections"):
            try:
                handle.set_max_connections(self._max_peers)
            except Exception:
                pass
        self._seq_counter += 1
        gid = f"lt_{self._seq_counter}_{secrets.token_hex(4)}"
        now = time.monotonic()
        self._handles[gid] = handle
        self._meta_times[gid] = (now, 0.0)
        if is_private:
            self._private_gids.add(gid)
        if sequential:
            self._sequential_gids.add(gid)
        return gid

    def _clear_duplicate_error_flag(self, params: Any, lt: Any) -> None:
        if hasattr(lt, "torrent_flags") and hasattr(params, "flags"):
            for fname in ("paused", "duplicate_is_error", "auto_managed"):
                fl = getattr(lt.torrent_flags, fname, None)
                if fl is not None:
                    try:
                        params.flags &= ~fl
                    except Exception:
                        pass

    def add_magnet(self, magnet_url: str, save_dir: str, sequential: bool = False) -> str:
        lt = self._require_lt()
        norm_save_dir = _normalize_daemon_save_dir(save_dir)

        with self._lock:
            if self._ses is None:
                self.ensure_running()
            params = lt.parse_magnet_uri(magnet_url)
            params.save_path = norm_save_dir
            self._clear_duplicate_error_flag(params, lt)
            existing = list(getattr(params, "trackers", []) or [])
            is_priv = _looks_like_private_magnet(existing)
            if is_priv:
                if hasattr(lt, "torrent_flags") and hasattr(params, "flags"):
                    for flag_name in ("disable_dht", "disable_pex", "disable_lsd"):
                        fl = getattr(lt.torrent_flags, flag_name, None)
                        if fl is not None:
                            try:
                                params.flags |= fl
                            except Exception:
                                pass
            else:
                seen_tr = set(existing)
                merged_tr = list(existing)
                for tr in DEFAULT_PUBLIC_TRACKERS:
                    if tr not in seen_tr:
                        seen_tr.add(tr)
                        merged_tr.append(tr)
                params.trackers = merged_tr
                if hasattr(params, "tracker_tiers"):
                    params.tracker_tiers = list(range(len(merged_tr)))
            handle = self._ses.add_torrent(params)
            if hasattr(handle, "clear_error"):
                try:
                    handle.clear_error()
                except Exception:
                    pass
            if hasattr(handle, "resume"):
                try:
                    handle.resume()
                except Exception:
                    pass
            if sequential:
                self._enable_sequential(handle, lt)
            return self._register_handle(handle, is_private=is_priv, sequential=sequential)

    def add_torrent_b64(self, torrent_b64: str, save_dir: str, sequential: bool = False) -> str:
        lt = self._require_lt()
        norm_save_dir = _normalize_daemon_save_dir(save_dir)

        raw = base64.b64decode(torrent_b64)
        is_priv = _is_raw_torrent_private(raw)
        raw = inject_trackers_into_torrent(raw)
        with self._lock:
            if self._ses is None:
                self.ensure_running()
            try:
                ti = lt.torrent_info(raw)
            except Exception:
                ti = lt.torrent_info(lt.bdecode(raw))
            try:
                if hasattr(ti, "priv") and ti.priv():
                    is_priv = True
            except Exception:
                pass
            if hasattr(lt, "add_torrent_params"):
                atp = lt.add_torrent_params()
                atp.ti = ti
                atp.save_path = norm_save_dir
                self._clear_duplicate_error_flag(atp, lt)
                if is_priv and hasattr(lt, "torrent_flags") and hasattr(atp, "flags"):
                    for flag_name in ("disable_dht", "disable_pex", "disable_lsd"):
                        fl = getattr(lt.torrent_flags, flag_name, None)
                        if fl is not None:
                            try:
                                atp.flags |= fl
                            except Exception:
                                pass
                handle = self._ses.add_torrent(atp)
            else:
                handle = self._ses.add_torrent({"ti": ti, "save_path": norm_save_dir})
            if hasattr(handle, "clear_error"):
                try:
                    handle.clear_error()
                except Exception:
                    pass
            if hasattr(handle, "resume"):
                try:
                    handle.resume()
                except Exception:
                    pass
            if sequential:
                self._enable_sequential(handle, lt)
            gid = self._register_handle(handle, is_private=is_priv, sequential=sequential)
            # Already came from a .torrent payload — never overwrite or re-serialize it in tell_status
            self._saved_meta_gids.add(gid)
            if sequential:
                self._seq_applied_gids.add(gid)
            return gid

    def tell_status(self, gid: str) -> dict[str, Any]:
        with self._lock:
            handle = self._handles.get(gid)
            if handle is None or not handle.is_valid():
                return {"status": "removed"}
            lt = _import_libtorrent()
            try:
                q_flag = getattr(getattr(lt, "torrent_handle", None), "query_name", None)
                st = handle.status(q_flag) if q_flag is not None else handle.status()
            except TypeError:
                st = handle.status()
            err = str(getattr(st, "error", "") or "")
            if hasattr(st, "errc") and getattr(st.errc, "value", lambda: 0)():
                err = st.errc.message()
            if err:
                return {"status": "error", "errorMessage": err}

            total = int(getattr(st, "total_wanted", 0) or 0)
            done = int(getattr(st, "total_wanted_done", 0) or 0)
            ul_bytes = int(getattr(st, "total_payload_upload", 0) or 0)
            dl_bps = int(getattr(st, "download_rate", 0) or 0)
            ul_bps = int(getattr(st, "upload_rate", 0) or 0)
            peers = int(getattr(st, "num_peers", 0) or 0)
            seeders = int(getattr(st, "num_seeds", 0) or 0)
            if hasattr(st, "paused"):
                paused = bool(st.paused)
            elif hasattr(st, "flags") and lt is not None and hasattr(lt, "torrent_flags"):
                paused = bool(st.flags & lt.torrent_flags.paused)
            else:
                paused = False
            st_state_name = str(getattr(st, "state", "") or "").lower()
            is_checking = "checking" in st_state_name
            has_meta = bool(getattr(st, "has_metadata", False)) or (
                hasattr(handle, "has_metadata") and bool(handle.has_metadata())
            )
            is_finished = has_meta and (not is_checking) and (bool(getattr(st, "is_finished", False)) or (total > 0 and done >= total))
            if is_checking and total > 0 and done >= total:
                done = max(0, total - 1)
            bt_name = str(getattr(st, "name", "") or "") if has_meta else ""
            meta_done_gids = self._meta_processed_gids
            need_seq = gid in self._sequential_gids and gid not in self._seq_applied_gids
            need_save = gid not in self._saved_meta_gids and gid not in self._private_gids
            raw_meta_to_save: bytes | None = None
            if has_meta and (gid not in meta_done_gids or not bt_name or need_seq or need_save):
                try:
                    ti_obj = handle.torrent_file()
                    if ti_obj is not None:
                        if not bt_name:
                            bt_name = str(ti_obj.name() or "")
                        if hasattr(ti_obj, "priv") and ti_obj.priv() is True:
                            self._private_gids.add(gid)
                        # Apply sequential piece priorities once metadata arrives (decoupled from metadata caching)
                        if gid in self._sequential_gids and gid not in self._seq_applied_gids and lt is not None:
                            self._seq_applied_gids.add(gid)
                            self._enable_sequential(handle, lt)
                        # Cache public P2P-resolved metadata to disk OUTSIDE self._lock so future resumes are instant
                        if (
                            gid not in self._saved_meta_gids
                            and gid not in self._private_gids
                            and lt is not None
                            and hasattr(lt, "create_torrent")
                        ):
                            self._saved_meta_gids.add(gid)
                            try:
                                raw_gen = lt.bencode(lt.create_torrent(ti_obj).generate())
                                if isinstance(raw_gen, bytes) and raw_gen and not _is_raw_torrent_private(raw_gen):
                                    raw_meta_to_save = raw_gen
                            except Exception:
                                pass
                        meta_done_gids.add(gid)
                except Exception:
                    pass

            is_priv_gid = gid in self._private_gids
            if not paused and not is_finished and _should_trigger_stall_reannounce(self._meta_times, gid, peers, dl_bps):
                try:
                    if hasattr(handle, "force_reannounce"):
                        handle.force_reannounce()
                    if self._enable_dht and not is_priv_gid and hasattr(handle, "force_dht_announce"):
                        handle.force_dht_announce()
                except Exception:
                    pass

            if paused and not is_finished:
                a_status = "paused"
            elif is_finished:
                a_status = "active" if not paused else "complete"
            else:
                a_status = "active"

            result_dict = _normalized_bt_status(
                gid=gid,
                status=a_status,
                total_bytes=total,
                completed_bytes=done,
                upload_bytes=ul_bytes,
                dl_bps=dl_bps,
                ul_bps=ul_bps,
                connections=peers,
                seeders=seeders,
                name=bt_name,
            )
        if raw_meta_to_save:
            try:
                save_torrent_bytes_to_disk(raw_meta_to_save, overwrite=False)
            except Exception:
                pass
        return result_dict

    def pause(self, gid: str) -> None:
        with self._lock:
            handle = self._handles.get(gid)
            if handle is not None and handle.is_valid():
                lt = _import_libtorrent()
                if lt is not None:
                    try:
                        if hasattr(lt, "torrent_flags") and hasattr(handle, "unset_flags"):
                            handle.unset_flags(lt.torrent_flags.auto_managed)
                    except Exception:
                        pass
                handle.pause()

    def unpause(self, gid: str) -> None:
        with self._lock:
            handle = self._handles.get(gid)
            if handle is not None and handle.is_valid():
                if hasattr(handle, "clear_error"):
                    try:
                        handle.clear_error()
                    except Exception:
                        pass
                handle.resume()

    def remove(self, gid: str, delete_files: bool = False) -> None:
        with self._lock:
            self._meta_times.pop(gid, None)
            self._private_gids.discard(gid)
            self._saved_meta_gids.discard(gid)
            self._meta_processed_gids.discard(gid)
            self._sequential_gids.discard(gid)
            self._seq_applied_gids.discard(gid)
            handle = self._handles.pop(gid, None)
            if handle is not None and self._ses is not None and handle.is_valid():
                try:
                    if delete_files:
                        lt = _import_libtorrent()
                        del_flag = getattr(getattr(lt, "session", None), "delete_files", None) or getattr(
                            getattr(lt, "options_t", None), "delete_files", None
                        )
                        if del_flag is not None:
                            self._ses.remove_torrent(handle, del_flag)
                            return
                    self._ses.remove_torrent(handle)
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
            if self._ses is None:
                return
            lt = _import_libtorrent()
            patch: dict[str, Any] = {
                "download_rate_limit": int(dl_limit_kbps) * 1024 if dl_limit_kbps > 0 else 0,
                "upload_rate_limit": int(ul_limit_kbps) * 1024 if ul_limit_kbps > 0 else 0,
            }
            if max_peers is not None:
                peers_n = max(10, min(500, int(max_peers)))
                self._max_peers = peers_n
                patch["connections_limit"] = max(500, peers_n * 4)
                for h in list(self._handles.values()):
                    try:
                        if h.is_valid() and hasattr(h, "set_max_connections"):
                            h.set_max_connections(peers_n)
                    except Exception:
                        pass
            if enable_dht is not None:
                self._enable_dht = bool(enable_dht)
                patch["enable_dht"] = bool(enable_dht)
                patch["enable_lsd"] = bool(enable_dht)
            if require_encryption is not None and lt is not None:
                self._apply_enc_settings(lt, patch, bool(require_encryption))
            if listen_port is not None:
                lport = max(1024, min(65535, int(listen_port)))
                patch["listen_interfaces"] = f"0.0.0.0:{lport},[::]:{lport}"
            if sequential is not None:
                for g, h in list(self._handles.items()):
                    try:
                        if not h.is_valid():
                            continue
                        if sequential:
                            self._sequential_gids.add(g)
                            if lt is not None:
                                self._enable_sequential(h, lt)
                        else:
                            self._sequential_gids.discard(g)
                            self._seq_applied_gids.discard(g)
                            self._disable_sequential(h, lt)
                    except Exception:
                        pass
            self._safe_apply_lt_settings(self._ses, lt, patch)

    def shutdown(self) -> None:
        with self._lock:
            self._closed = True
            if self._ses is not None and self._enable_dht:
                lt = _import_libtorrent()
                dht_path = _lt_dht_state_path()
                if (
                    lt is not None
                    and hasattr(lt, "write_session_params_buf")
                    and hasattr(lt, "save_state_flags_t")
                    and hasattr(self._ses, "session_state")
                ):
                    try:
                        buf = bytes(
                            lt.write_session_params_buf(
                                self._ses.session_state(lt.save_state_flags_t.save_dht_state)
                            )
                        )
                        if buf:
                            _atomic_write_bytes(dht_path, buf)
                    except Exception:
                        pass
                elif lt is not None and hasattr(self._ses, "save_state") and hasattr(lt, "bencode"):
                    # libtorrent 1.2 fallback
                    try:
                        flags = getattr(getattr(lt, "save_state_flags_t", None), "save_dht_state", 0x004)
                        state_dict = self._ses.save_state(flags)
                        buf = bytes(lt.bencode(state_dict))
                        if buf:
                            _atomic_write_bytes(dht_path, buf)
                    except Exception:
                        pass
            self._meta_times.clear()
            self._private_gids.clear()
            self._saved_meta_gids.clear()
            self._meta_processed_gids.clear()
            self._sequential_gids.clear()
            self._seq_applied_gids.clear()
            self._handles.clear()
            self._ses = None
