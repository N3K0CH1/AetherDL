# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Dual-patchable dependency hooks ensuring patches on `aether_dl.downloader.*` or canonical submodules intercept cleanly."""

from __future__ import annotations

from typing import Any

from ..archives import (
    detect_archive_encryption as _orig_detect_archive_encryption,
    detect_archive_file_encryption as _orig_detect_archive_file_encryption,
    extract_archive as _orig_extract_archive,
)
from ..cookies import load_cookie_jar as _orig_load_cookie_jar, ydl_cookie_opts as _orig_ydl_cookie_opts
from ..fs_io import (
    _O_BINARY as _ORIG_O_BINARY,
    _ensure_disk_space as _orig_ensure_disk_space,
    _fast_preallocate as _orig_fast_preallocate,
    _resolve_facade_attr,
    compute_file_sha256 as _orig_compute_file_sha256,
)
from ..host_resolvers import is_file_host as _orig_is_file_host, resolve_file_host as _orig_resolve_file_host
from ..mega_engine import resolve_mega_url as _orig_resolve_mega_url, stream_mega_file as _orig_stream_mega_file
from ..net_utils import make_http_client as _orig_make_http_client
from ..platform_utils import (
    detect_js_runtimes as _orig_detect_js_runtimes,
    find_binary as _orig_find_binary,
    has_ffmpeg as _orig_has_ffmpeg,
)
from ..torrent_engine import (
    create_torrent_backend as _orig_create_torrent_backend,
    has_torrent_engine as _orig_has_torrent_engine,
    save_torrent_bytes_to_disk as _orig_save_torrent_bytes_to_disk,
)
from .chunk_coordinator import _try_bisect_straggler as _orig_try_bisect_straggler

try:
    import yt_dlp as _orig_yt_dlp
except ImportError:  # pragma: no cover
    _orig_yt_dlp = None  # type: ignore[assignment]


def _dl_hook(attr_name: str, orig_val: Any, source_module: str | None = None) -> Any:
    return _resolve_facade_attr("aether_dl.downloader", attr_name, orig_val, orig_val, source_module)


def _is_http_client_mocked() -> bool:
    return _dl_hook("make_http_client", _orig_make_http_client, "aether_dl.net_utils") is not _orig_make_http_client


def _get_o_binary() -> int:
    return int(_dl_hook("_O_BINARY", _ORIG_O_BINARY, "aether_dl.fs_io"))


def _get_yt_dlp() -> Any:
    return _dl_hook("yt_dlp", _orig_yt_dlp)


def get_resolve_file_host_fn() -> Any:
    return _dl_hook("resolve_file_host", _orig_resolve_file_host, "aether_dl.host_resolvers")


def _ensure_disk_space(*args: Any, **kwargs: Any) -> None:
    _dl_hook("_ensure_disk_space", _orig_ensure_disk_space, "aether_dl.fs_io")(*args, **kwargs)


def _fast_preallocate(*args: Any, **kwargs: Any) -> None:
    _dl_hook("_fast_preallocate", _orig_fast_preallocate, "aether_dl.fs_io")(*args, **kwargs)


def _try_bisect_straggler(*args: Any, **kwargs: Any) -> int | None:
    return _dl_hook("_try_bisect_straggler", _orig_try_bisect_straggler, "aether_dl.engine.chunk_coordinator")(
        *args, **kwargs
    )


def compute_file_sha256(*args: Any, **kwargs: Any) -> str:
    return str(_dl_hook("compute_file_sha256", _orig_compute_file_sha256, "aether_dl.fs_io")(*args, **kwargs))


def create_torrent_backend(*args: Any, **kwargs: Any) -> Any:
    return _dl_hook("create_torrent_backend", _orig_create_torrent_backend, "aether_dl.torrent_engine")(
        *args, **kwargs
    )


def detect_js_runtimes(*args: Any, **kwargs: Any) -> dict[str, dict[str, str]]:
    return _dl_hook("detect_js_runtimes", _orig_detect_js_runtimes, "aether_dl.platform_utils")(*args, **kwargs)


def detect_archive_encryption(*args: Any, **kwargs: Any) -> bool | None:
    return _dl_hook("detect_archive_encryption", _orig_detect_archive_encryption, "aether_dl.archives")(
        *args, **kwargs
    )


def detect_archive_file_encryption(*args: Any, **kwargs: Any) -> bool | None:
    return _dl_hook("detect_archive_file_encryption", _orig_detect_archive_file_encryption, "aether_dl.archives")(
        *args, **kwargs
    )


def extract_archive(*args: Any, **kwargs: Any) -> Any:
    return _dl_hook("extract_archive", _orig_extract_archive, "aether_dl.archives")(*args, **kwargs)


def find_binary(*args: Any, **kwargs: Any) -> str | None:
    return _dl_hook("find_binary", _orig_find_binary, "aether_dl.platform_utils")(*args, **kwargs)


def has_ffmpeg(*args: Any, **kwargs: Any) -> bool:
    return bool(_dl_hook("has_ffmpeg", _orig_has_ffmpeg, "aether_dl.platform_utils")(*args, **kwargs))


def has_torrent_engine(*args: Any, **kwargs: Any) -> bool:
    return bool(_dl_hook("has_torrent_engine", _orig_has_torrent_engine, "aether_dl.torrent_engine")(*args, **kwargs))


def is_file_host(*args: Any, **kwargs: Any) -> bool:
    return bool(_dl_hook("is_file_host", _orig_is_file_host, "aether_dl.host_resolvers")(*args, **kwargs))


def load_cookie_jar(*args: Any, **kwargs: Any) -> Any:
    return _dl_hook("load_cookie_jar", _orig_load_cookie_jar, "aether_dl.cookies")(*args, **kwargs)


def make_http_client(*args: Any, **kwargs: Any) -> Any:
    return _dl_hook("make_http_client", _orig_make_http_client, "aether_dl.net_utils")(*args, **kwargs)


def resolve_file_host(*args: Any, **kwargs: Any) -> Any:
    return _dl_hook("resolve_file_host", _orig_resolve_file_host, "aether_dl.host_resolvers")(*args, **kwargs)


def resolve_mega_url(*args: Any, **kwargs: Any) -> Any:
    return _dl_hook("resolve_mega_url", _orig_resolve_mega_url, "aether_dl.mega_engine")(*args, **kwargs)


def save_torrent_bytes_to_disk(*args: Any, **kwargs: Any) -> str:
    return _dl_hook("save_torrent_bytes_to_disk", _orig_save_torrent_bytes_to_disk, "aether_dl.torrent_engine")(
        *args, **kwargs
    )


def stream_mega_file(*args: Any, **kwargs: Any) -> Any:
    return _dl_hook("stream_mega_file", _orig_stream_mega_file, "aether_dl.mega_engine")(*args, **kwargs)


def ydl_cookie_opts(*args: Any, **kwargs: Any) -> dict[str, Any]:
    return _dl_hook("ydl_cookie_opts", _orig_ydl_cookie_opts, "aether_dl.cookies")(*args, **kwargs)
