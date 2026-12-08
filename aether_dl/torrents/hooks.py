# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Shared dual-patch hook trampolines for BitTorrent backend modules (`aether_dl.torrents.*`)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .bencode import _ensure_aria2_dht_bootstrapped as _orig_ensure_aria2_dht
from .common import (
    _dht_file_path as _orig_dht_file_path,
    _free_port as _orig_free_port,
    _lt_dht_state_path as _orig_lt_dht_state_path,
    _te_attr,
)
from .discovery import (
    _find_binary as _orig_find_binary,
    _find_qbittorrent_binary as _orig_find_qb_binary,
    _import_libtorrent as _orig_import_libtorrent,
)


def _find_binary(name: str) -> str | None:
    return _te_attr("_find_binary", _orig_find_binary, _orig_find_binary, "aether_dl.torrents.discovery")(name)


def _find_qbittorrent_binary() -> str | None:
    return _te_attr(
        "_find_qbittorrent_binary",
        _orig_find_qb_binary,
        _orig_find_qb_binary,
        "aether_dl.torrents.discovery",
    )()


def _free_port() -> int:
    return int(_te_attr("_free_port", _orig_free_port, _orig_free_port, "aether_dl.torrents.common")())


def _dht_file_path() -> Path:
    return _te_attr("_dht_file_path", _orig_dht_file_path, _orig_dht_file_path, "aether_dl.torrents.common")()


def _lt_dht_state_path() -> Path:
    return _te_attr(
        "_lt_dht_state_path",
        _orig_lt_dht_state_path,
        _orig_lt_dht_state_path,
        "aether_dl.torrents.common",
    )()


def _import_libtorrent() -> Any:
    return _te_attr(
        "_import_libtorrent",
        _orig_import_libtorrent,
        _orig_import_libtorrent,
        "aether_dl.torrents.discovery",
    )()


def _ensure_aria2_dht_bootstrapped(*args: Any, **kwargs: Any) -> bool:
    return bool(
        _te_attr(
            "_ensure_aria2_dht_bootstrapped",
            _orig_ensure_aria2_dht,
            _orig_ensure_aria2_dht,
            "aether_dl.torrents.bencode",
        )(*args, **kwargs)
    )
