# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Modular BitTorrent metadata parser and multi-backend P2P engine package."""

from __future__ import annotations

from .aria2 import Aria2RpcManager
from .bencode import (
    _RawBencode,
    _bdecode_next,
    _bencode_raw,
    _bootstrap_dht_nodes,
    _enrich_magnet_trackers,
    _ensure_aria2_dht_bootstrapped,
    _extract_root_trackers,
    _is_raw_torrent_private,
    _is_torrent_private,
    _looks_like_private_magnet,
    _make_torrent_http_client,
    _normalize_infohash_hex,
    _require_magnet_infohash_hex,
    _walk_v2_file_tree,
    _write_aria2_dht_dat,
    bdecode,
    fetch_magnet_torrent_bytes,
    inject_trackers_into_torrent,
    load_torrent_b64_from_resolved,
    parse_magnet_url,
    parse_torrent_bytes,
    save_torrent_bytes_to_disk,
)
from .common import (
    DEFAULT_DHT_ENTRY_POINT,
    DEFAULT_PUBLIC_TRACKERS,
    DHT_BOOTSTRAP_ROUTERS,
    MAX_MAGNET_TORRENT_BYTES,
    TORRENT_ENGINE_PRIORITY,
    VALID_TORRENT_ENGINES,
    _MAX_TORRENT_B64_CHARS,
    _PooledHttpRpcMixin,
    _RECENT_RPC_PORTS,
    _RpcClientProxy,
    _atomic_write_bytes,
    _cache_dir,
    _cleanup_all_daemons_atexit,
    _dht_file_path,
    _free_port,
    _linux_pdeathsig_preexec,
    _lt_dht_state_path,
    _normalize_daemon_save_dir,
    _normalized_bt_status,
    _pick_free_port,
    _popen_daemon_kwargs,
    _qb_dht_cache_path,
    _read_bounded_torrent_bytes,
    _register_daemon_atexit,
    _resolve_local_torrent_path,
    _rt_dht_cache_path,
    _should_trigger_stall_reannounce,
    _strip_win_extended_prefix,
    _supports_extent_falloc,
    _te_attr,
    _terminate_daemon_proc,
    _torrents_store_dir,
    _tr_dht_cache_path,
)
from .discovery import (
    _BINARY_VERSION_CACHE,
    _LIBTORRENT_IMPORT_FAILED,
    _find_binary,
    _find_qbittorrent_binary,
    _import_libtorrent,
    _probe_binary_version,
    _safe_find_library,
    _search_prefixes,
    analyze_torrent_source,
    detect_system_libtorrent_libs,
    detect_torrent_engines,
    has_aria2c,
    has_libtorrent,
    has_qbittorrent,
    has_rtorrent,
    has_torrent_engine,
    has_transmission,
    resolve_torrent_engine_id,
)
from .libtorrent_backend import LibtorrentSessionManager
from .qbittorrent import QBittorrentRpcManager
from .rtorrent import RtorrentSessionManager
from .transmission import TransmissionRpcManager


_ORIG_RESOLVE_TORRENT_ENGINE_ID = resolve_torrent_engine_id


def create_torrent_backend(
    preferred: str = "auto",
) -> LibtorrentSessionManager | QBittorrentRpcManager | TransmissionRpcManager | RtorrentSessionManager | Aria2RpcManager:
    """Return requested or best available BitTorrent engine (`libtorrent` > `qbittorrent` > `transmission` > `rtorrent` > `aria2c`)."""
    resolve_fn = _te_attr(
        "resolve_torrent_engine_id",
        resolve_torrent_engine_id,
        _ORIG_RESOLVE_TORRENT_ENGINE_ID,
        "aether_dl.torrents.discovery",
    )
    chosen = resolve_fn(preferred)
    if chosen == "libtorrent":
        return LibtorrentSessionManager()
    if chosen == "qbittorrent":
        return QBittorrentRpcManager()
    if chosen == "transmission":
        return TransmissionRpcManager()
    if chosen == "rtorrent":
        return RtorrentSessionManager()
    return Aria2RpcManager()


__all__ = [
    "Aria2RpcManager",
    "DEFAULT_DHT_ENTRY_POINT",
    "DEFAULT_PUBLIC_TRACKERS",
    "DHT_BOOTSTRAP_ROUTERS",
    "LibtorrentSessionManager",
    "MAX_MAGNET_TORRENT_BYTES",
    "QBittorrentRpcManager",
    "RtorrentSessionManager",
    "TORRENT_ENGINE_PRIORITY",
    "TransmissionRpcManager",
    "VALID_TORRENT_ENGINES",
    "_BINARY_VERSION_CACHE",
    "_LIBTORRENT_IMPORT_FAILED",
    "_MAX_TORRENT_B64_CHARS",
    "_PooledHttpRpcMixin",
    "_RECENT_RPC_PORTS",
    "_RawBencode",
    "_RpcClientProxy",
    "_atomic_write_bytes",
    "_bdecode_next",
    "_bencode_raw",
    "_bootstrap_dht_nodes",
    "_cache_dir",
    "_cleanup_all_daemons_atexit",
    "_dht_file_path",
    "_enrich_magnet_trackers",
    "_ensure_aria2_dht_bootstrapped",
    "_extract_root_trackers",
    "_find_binary",
    "_find_qbittorrent_binary",
    "_free_port",
    "_import_libtorrent",
    "_is_raw_torrent_private",
    "_is_torrent_private",
    "_linux_pdeathsig_preexec",
    "_looks_like_private_magnet",
    "_lt_dht_state_path",
    "_make_torrent_http_client",
    "_normalize_daemon_save_dir",
    "_normalize_infohash_hex",
    "_normalized_bt_status",
    "_pick_free_port",
    "_popen_daemon_kwargs",
    "_probe_binary_version",
    "_qb_dht_cache_path",
    "_read_bounded_torrent_bytes",
    "_register_daemon_atexit",
    "_require_magnet_infohash_hex",
    "_resolve_local_torrent_path",
    "_rt_dht_cache_path",
    "_safe_find_library",
    "_search_prefixes",
    "_should_trigger_stall_reannounce",
    "_strip_win_extended_prefix",
    "_supports_extent_falloc",
    "_terminate_daemon_proc",
    "_torrents_store_dir",
    "_tr_dht_cache_path",
    "_walk_v2_file_tree",
    "_write_aria2_dht_dat",
    "analyze_torrent_source",
    "bdecode",
    "create_torrent_backend",
    "detect_system_libtorrent_libs",
    "detect_torrent_engines",
    "fetch_magnet_torrent_bytes",
    "has_aria2c",
    "has_libtorrent",
    "has_qbittorrent",
    "has_rtorrent",
    "has_torrent_engine",
    "has_transmission",
    "inject_trackers_into_torrent",
    "load_torrent_b64_from_resolved",
    "parse_magnet_url",
    "parse_torrent_bytes",
    "resolve_torrent_engine_id",
    "save_torrent_bytes_to_disk",
]
